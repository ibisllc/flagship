"use strict";

(() => {
  var __defProp = Object.defineProperty;
  var __defNormalProp = (obj2, key, value) => key in obj2 ? __defProp(obj2, key, {
    enumerable: true,
    configurable: true,
    writable: true,
    value
  }) : obj2[key] = value;
  var __export = (target, all) => {
    for (var name in all) __defProp(target, name, {
      get: all[name],
      enumerable: true
    });
  };
  var __publicField = (obj2, key, value) => __defNormalProp(obj2, typeof key !== "symbol" ? key + "" : key, value);

  // src/engineShims.js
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

  // ../protocol/dist/serviceId.js
  var APP_SLUG_MAX = 30;

  // ../../node_modules/@noble/hashes/esm/utils.js
  function isBytes(a) {
    return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array";
  }
  function abytes(b, ...lengths) {
    if (!isBytes(b)) throw new Error("Uint8Array expected");
    if (lengths.length > 0 && !lengths.includes(b.length)) throw new Error("Uint8Array expected of length " + lengths + ", got length=" + b.length);
  }
  function aexists(instance, checkFinished = true) {
    if (instance.destroyed) throw new Error("Hash instance has been destroyed");
    if (checkFinished && instance.finished) throw new Error("Hash#digest() has already been called");
  }
  function aoutput(out, instance) {
    abytes(out);
    const min = instance.outputLen;
    if (out.length < min) {
      throw new Error("digestInto() expects output buffer of length at least " + min);
    }
  }
  function clean(...arrays) {
    for (let i = 0; i < arrays.length; i++) {
      arrays[i].fill(0);
    }
  }
  function createView(arr) {
    return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
  }
  function rotr(word, shift) {
    return word << 32 - shift | word >>> shift;
  }
  function utf8ToBytes(str2) {
    if (typeof str2 !== "string") throw new Error("string expected");
    return new Uint8Array(new TextEncoder().encode(str2));
  }
  function toBytes(data) {
    if (typeof data === "string") data = utf8ToBytes(data);
    abytes(data);
    return data;
  }
  var Hash = class {};
  function createHasher(hashCons) {
    const hashC = msg => hashCons().update(toBytes(msg)).digest();
    const tmp = hashCons();
    hashC.outputLen = tmp.outputLen;
    hashC.blockLen = tmp.blockLen;
    hashC.create = () => hashCons();
    return hashC;
  }

  // ../../node_modules/@noble/hashes/esm/_md.js
  function setBigUint64(view, byteOffset, value, isLE2) {
    if (typeof view.setBigUint64 === "function") return view.setBigUint64(byteOffset, value, isLE2);
    const _32n4 = BigInt(32);
    const _u32_max = BigInt(4294967295);
    const wh = Number(value >> _32n4 & _u32_max);
    const wl = Number(value & _u32_max);
    const h2 = isLE2 ? 4 : 0;
    const l = isLE2 ? 0 : 4;
    view.setUint32(byteOffset + h2, wh, isLE2);
    view.setUint32(byteOffset + l, wl, isLE2);
  }
  function Chi(a, b, c) {
    return a & b ^ ~a & c;
  }
  function Maj(a, b, c) {
    return a & b ^ a & c ^ b & c;
  }
  var HashMD = class extends Hash {
    constructor(blockLen, outputLen, padOffset, isLE2) {
      super();
      this.finished = false;
      this.length = 0;
      this.pos = 0;
      this.destroyed = false;
      this.blockLen = blockLen;
      this.outputLen = outputLen;
      this.padOffset = padOffset;
      this.isLE = isLE2;
      this.buffer = new Uint8Array(blockLen);
      this.view = createView(this.buffer);
    }
    update(data) {
      aexists(this);
      data = toBytes(data);
      abytes(data);
      const {
        view,
        buffer,
        blockLen
      } = this;
      const len = data.length;
      for (let pos = 0; pos < len;) {
        const take = Math.min(blockLen - this.pos, len - pos);
        if (take === blockLen) {
          const dataView = createView(data);
          for (; blockLen <= len - pos; pos += blockLen) this.process(dataView, pos);
          continue;
        }
        buffer.set(data.subarray(pos, pos + take), this.pos);
        this.pos += take;
        pos += take;
        if (this.pos === blockLen) {
          this.process(view, 0);
          this.pos = 0;
        }
      }
      this.length += data.length;
      this.roundClean();
      return this;
    }
    digestInto(out) {
      aexists(this);
      aoutput(out, this);
      this.finished = true;
      const {
        buffer,
        view,
        blockLen,
        isLE: isLE2
      } = this;
      let {
        pos
      } = this;
      buffer[pos++] = 128;
      clean(this.buffer.subarray(pos));
      if (this.padOffset > blockLen - pos) {
        this.process(view, 0);
        pos = 0;
      }
      for (let i = pos; i < blockLen; i++) buffer[i] = 0;
      setBigUint64(view, blockLen - 8, BigInt(this.length * 8), isLE2);
      this.process(view, 0);
      const oview = createView(out);
      const len = this.outputLen;
      if (len % 4) throw new Error("_sha2: outputLen should be aligned to 32bit");
      const outLen = len / 4;
      const state = this.get();
      if (outLen > state.length) throw new Error("_sha2: outputLen bigger than state");
      for (let i = 0; i < outLen; i++) oview.setUint32(4 * i, state[i], isLE2);
    }
    digest() {
      const {
        buffer,
        outputLen
      } = this;
      this.digestInto(buffer);
      const res = buffer.slice(0, outputLen);
      this.destroy();
      return res;
    }
    _cloneInto(to) {
      to || (to = new this.constructor());
      to.set(...this.get());
      const {
        blockLen,
        buffer,
        length,
        finished,
        destroyed,
        pos
      } = this;
      to.destroyed = destroyed;
      to.finished = finished;
      to.length = length;
      to.pos = pos;
      if (length % blockLen) to.buffer.set(buffer);
      return to;
    }
    clone() {
      return this._cloneInto();
    }
  };
  var SHA256_IV = /* @__PURE__ */Uint32Array.from([1779033703, 3144134277, 1013904242, 2773480762, 1359893119, 2600822924, 528734635, 1541459225]);
  var SHA512_IV = /* @__PURE__ */Uint32Array.from([1779033703, 4089235720, 3144134277, 2227873595, 1013904242, 4271175723, 2773480762, 1595750129, 1359893119, 2917565137, 2600822924, 725511199, 528734635, 4215389547, 1541459225, 327033209]);

  // ../../node_modules/@noble/hashes/esm/_u64.js
  var U32_MASK64 = /* @__PURE__ */BigInt(2 ** 32 - 1);
  var _32n = /* @__PURE__ */BigInt(32);
  function fromBig(n, le = false) {
    if (le) return {
      h: Number(n & U32_MASK64),
      l: Number(n >> _32n & U32_MASK64)
    };
    return {
      h: Number(n >> _32n & U32_MASK64) | 0,
      l: Number(n & U32_MASK64) | 0
    };
  }
  function split(lst, le = false) {
    const len = lst.length;
    let Ah = new Uint32Array(len);
    let Al = new Uint32Array(len);
    for (let i = 0; i < len; i++) {
      const {
        h: h2,
        l
      } = fromBig(lst[i], le);
      [Ah[i], Al[i]] = [h2, l];
    }
    return [Ah, Al];
  }
  var shrSH = (h2, _l, s) => h2 >>> s;
  var shrSL = (h2, l, s) => h2 << 32 - s | l >>> s;
  var rotrSH = (h2, l, s) => h2 >>> s | l << 32 - s;
  var rotrSL = (h2, l, s) => h2 << 32 - s | l >>> s;
  var rotrBH = (h2, l, s) => h2 << 64 - s | l >>> s - 32;
  var rotrBL = (h2, l, s) => h2 >>> s - 32 | l << 64 - s;
  function add(Ah, Al, Bh, Bl) {
    const l = (Al >>> 0) + (Bl >>> 0);
    return {
      h: Ah + Bh + (l / 2 ** 32 | 0) | 0,
      l: l | 0
    };
  }
  var add3L = (Al, Bl, Cl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0);
  var add3H = (low, Ah, Bh, Ch) => Ah + Bh + Ch + (low / 2 ** 32 | 0) | 0;
  var add4L = (Al, Bl, Cl, Dl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0);
  var add4H = (low, Ah, Bh, Ch, Dh) => Ah + Bh + Ch + Dh + (low / 2 ** 32 | 0) | 0;
  var add5L = (Al, Bl, Cl, Dl, El) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0) + (El >>> 0);
  var add5H = (low, Ah, Bh, Ch, Dh, Eh) => Ah + Bh + Ch + Dh + Eh + (low / 2 ** 32 | 0) | 0;

  // ../../node_modules/@noble/hashes/esm/sha2.js
  var SHA256_K = /* @__PURE__ */Uint32Array.from([1116352408, 1899447441, 3049323471, 3921009573, 961987163, 1508970993, 2453635748, 2870763221, 3624381080, 310598401, 607225278, 1426881987, 1925078388, 2162078206, 2614888103, 3248222580, 3835390401, 4022224774, 264347078, 604807628, 770255983, 1249150122, 1555081692, 1996064986, 2554220882, 2821834349, 2952996808, 3210313671, 3336571891, 3584528711, 113926993, 338241895, 666307205, 773529912, 1294757372, 1396182291, 1695183700, 1986661051, 2177026350, 2456956037, 2730485921, 2820302411, 3259730800, 3345764771, 3516065817, 3600352804, 4094571909, 275423344, 430227734, 506948616, 659060556, 883997877, 958139571, 1322822218, 1537002063, 1747873779, 1955562222, 2024104815, 2227730452, 2361852424, 2428436474, 2756734187, 3204031479, 3329325298]);
  var SHA256_W = /* @__PURE__ */new Uint32Array(64);
  var SHA256 = class extends HashMD {
    constructor(outputLen = 32) {
      super(64, outputLen, 8, false);
      this.A = SHA256_IV[0] | 0;
      this.B = SHA256_IV[1] | 0;
      this.C = SHA256_IV[2] | 0;
      this.D = SHA256_IV[3] | 0;
      this.E = SHA256_IV[4] | 0;
      this.F = SHA256_IV[5] | 0;
      this.G = SHA256_IV[6] | 0;
      this.H = SHA256_IV[7] | 0;
    }
    get() {
      const {
        A,
        B: B2,
        C: C2,
        D: D3,
        E,
        F: F2,
        G: G2,
        H
      } = this;
      return [A, B2, C2, D3, E, F2, G2, H];
    }
    // prettier-ignore
    set(A, B2, C2, D3, E, F2, G2, H) {
      this.A = A | 0;
      this.B = B2 | 0;
      this.C = C2 | 0;
      this.D = D3 | 0;
      this.E = E | 0;
      this.F = F2 | 0;
      this.G = G2 | 0;
      this.H = H | 0;
    }
    process(view, offset) {
      for (let i = 0; i < 16; i++, offset += 4) SHA256_W[i] = view.getUint32(offset, false);
      for (let i = 16; i < 64; i++) {
        const W15 = SHA256_W[i - 15];
        const W2 = SHA256_W[i - 2];
        const s0 = rotr(W15, 7) ^ rotr(W15, 18) ^ W15 >>> 3;
        const s1 = rotr(W2, 17) ^ rotr(W2, 19) ^ W2 >>> 10;
        SHA256_W[i] = s1 + SHA256_W[i - 7] + s0 + SHA256_W[i - 16] | 0;
      }
      let {
        A,
        B: B2,
        C: C2,
        D: D3,
        E,
        F: F2,
        G: G2,
        H
      } = this;
      for (let i = 0; i < 64; i++) {
        const sigma1 = rotr(E, 6) ^ rotr(E, 11) ^ rotr(E, 25);
        const T1 = H + sigma1 + Chi(E, F2, G2) + SHA256_K[i] + SHA256_W[i] | 0;
        const sigma0 = rotr(A, 2) ^ rotr(A, 13) ^ rotr(A, 22);
        const T2 = sigma0 + Maj(A, B2, C2) | 0;
        H = G2;
        G2 = F2;
        F2 = E;
        E = D3 + T1 | 0;
        D3 = C2;
        C2 = B2;
        B2 = A;
        A = T1 + T2 | 0;
      }
      A = A + this.A | 0;
      B2 = B2 + this.B | 0;
      C2 = C2 + this.C | 0;
      D3 = D3 + this.D | 0;
      E = E + this.E | 0;
      F2 = F2 + this.F | 0;
      G2 = G2 + this.G | 0;
      H = H + this.H | 0;
      this.set(A, B2, C2, D3, E, F2, G2, H);
    }
    roundClean() {
      clean(SHA256_W);
    }
    destroy() {
      this.set(0, 0, 0, 0, 0, 0, 0, 0);
      clean(this.buffer);
    }
  };
  var K512 = /* @__PURE__ */(() => split(["0x428a2f98d728ae22", "0x7137449123ef65cd", "0xb5c0fbcfec4d3b2f", "0xe9b5dba58189dbbc", "0x3956c25bf348b538", "0x59f111f1b605d019", "0x923f82a4af194f9b", "0xab1c5ed5da6d8118", "0xd807aa98a3030242", "0x12835b0145706fbe", "0x243185be4ee4b28c", "0x550c7dc3d5ffb4e2", "0x72be5d74f27b896f", "0x80deb1fe3b1696b1", "0x9bdc06a725c71235", "0xc19bf174cf692694", "0xe49b69c19ef14ad2", "0xefbe4786384f25e3", "0x0fc19dc68b8cd5b5", "0x240ca1cc77ac9c65", "0x2de92c6f592b0275", "0x4a7484aa6ea6e483", "0x5cb0a9dcbd41fbd4", "0x76f988da831153b5", "0x983e5152ee66dfab", "0xa831c66d2db43210", "0xb00327c898fb213f", "0xbf597fc7beef0ee4", "0xc6e00bf33da88fc2", "0xd5a79147930aa725", "0x06ca6351e003826f", "0x142929670a0e6e70", "0x27b70a8546d22ffc", "0x2e1b21385c26c926", "0x4d2c6dfc5ac42aed", "0x53380d139d95b3df", "0x650a73548baf63de", "0x766a0abb3c77b2a8", "0x81c2c92e47edaee6", "0x92722c851482353b", "0xa2bfe8a14cf10364", "0xa81a664bbc423001", "0xc24b8b70d0f89791", "0xc76c51a30654be30", "0xd192e819d6ef5218", "0xd69906245565a910", "0xf40e35855771202a", "0x106aa07032bbd1b8", "0x19a4c116b8d2d0c8", "0x1e376c085141ab53", "0x2748774cdf8eeb99", "0x34b0bcb5e19b48a8", "0x391c0cb3c5c95a63", "0x4ed8aa4ae3418acb", "0x5b9cca4f7763e373", "0x682e6ff3d6b2b8a3", "0x748f82ee5defb2fc", "0x78a5636f43172f60", "0x84c87814a1f0ab72", "0x8cc702081a6439ec", "0x90befffa23631e28", "0xa4506cebde82bde9", "0xbef9a3f7b2c67915", "0xc67178f2e372532b", "0xca273eceea26619c", "0xd186b8c721c0c207", "0xeada7dd6cde0eb1e", "0xf57d4f7fee6ed178", "0x06f067aa72176fba", "0x0a637dc5a2c898a6", "0x113f9804bef90dae", "0x1b710b35131c471b", "0x28db77f523047d84", "0x32caab7b40c72493", "0x3c9ebe0a15c9bebc", "0x431d67c49c100d4c", "0x4cc5d4becb3e42b6", "0x597f299cfc657e2a", "0x5fcb6fab3ad6faec", "0x6c44198c4a475817"].map(n => BigInt(n))))();
  var SHA512_Kh = /* @__PURE__ */(() => K512[0])();
  var SHA512_Kl = /* @__PURE__ */(() => K512[1])();
  var SHA512_W_H = /* @__PURE__ */new Uint32Array(80);
  var SHA512_W_L = /* @__PURE__ */new Uint32Array(80);
  var SHA512 = class extends HashMD {
    constructor(outputLen = 64) {
      super(128, outputLen, 16, false);
      this.Ah = SHA512_IV[0] | 0;
      this.Al = SHA512_IV[1] | 0;
      this.Bh = SHA512_IV[2] | 0;
      this.Bl = SHA512_IV[3] | 0;
      this.Ch = SHA512_IV[4] | 0;
      this.Cl = SHA512_IV[5] | 0;
      this.Dh = SHA512_IV[6] | 0;
      this.Dl = SHA512_IV[7] | 0;
      this.Eh = SHA512_IV[8] | 0;
      this.El = SHA512_IV[9] | 0;
      this.Fh = SHA512_IV[10] | 0;
      this.Fl = SHA512_IV[11] | 0;
      this.Gh = SHA512_IV[12] | 0;
      this.Gl = SHA512_IV[13] | 0;
      this.Hh = SHA512_IV[14] | 0;
      this.Hl = SHA512_IV[15] | 0;
    }
    // prettier-ignore
    get() {
      const {
        Ah,
        Al,
        Bh,
        Bl,
        Ch,
        Cl,
        Dh,
        Dl,
        Eh,
        El,
        Fh,
        Fl,
        Gh,
        Gl,
        Hh,
        Hl
      } = this;
      return [Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl];
    }
    // prettier-ignore
    set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl) {
      this.Ah = Ah | 0;
      this.Al = Al | 0;
      this.Bh = Bh | 0;
      this.Bl = Bl | 0;
      this.Ch = Ch | 0;
      this.Cl = Cl | 0;
      this.Dh = Dh | 0;
      this.Dl = Dl | 0;
      this.Eh = Eh | 0;
      this.El = El | 0;
      this.Fh = Fh | 0;
      this.Fl = Fl | 0;
      this.Gh = Gh | 0;
      this.Gl = Gl | 0;
      this.Hh = Hh | 0;
      this.Hl = Hl | 0;
    }
    process(view, offset) {
      for (let i = 0; i < 16; i++, offset += 4) {
        SHA512_W_H[i] = view.getUint32(offset);
        SHA512_W_L[i] = view.getUint32(offset += 4);
      }
      for (let i = 16; i < 80; i++) {
        const W15h = SHA512_W_H[i - 15] | 0;
        const W15l = SHA512_W_L[i - 15] | 0;
        const s0h = rotrSH(W15h, W15l, 1) ^ rotrSH(W15h, W15l, 8) ^ shrSH(W15h, W15l, 7);
        const s0l = rotrSL(W15h, W15l, 1) ^ rotrSL(W15h, W15l, 8) ^ shrSL(W15h, W15l, 7);
        const W2h = SHA512_W_H[i - 2] | 0;
        const W2l = SHA512_W_L[i - 2] | 0;
        const s1h = rotrSH(W2h, W2l, 19) ^ rotrBH(W2h, W2l, 61) ^ shrSH(W2h, W2l, 6);
        const s1l = rotrSL(W2h, W2l, 19) ^ rotrBL(W2h, W2l, 61) ^ shrSL(W2h, W2l, 6);
        const SUMl = add4L(s0l, s1l, SHA512_W_L[i - 7], SHA512_W_L[i - 16]);
        const SUMh = add4H(SUMl, s0h, s1h, SHA512_W_H[i - 7], SHA512_W_H[i - 16]);
        SHA512_W_H[i] = SUMh | 0;
        SHA512_W_L[i] = SUMl | 0;
      }
      let {
        Ah,
        Al,
        Bh,
        Bl,
        Ch,
        Cl,
        Dh,
        Dl,
        Eh,
        El,
        Fh,
        Fl,
        Gh,
        Gl,
        Hh,
        Hl
      } = this;
      for (let i = 0; i < 80; i++) {
        const sigma1h = rotrSH(Eh, El, 14) ^ rotrSH(Eh, El, 18) ^ rotrBH(Eh, El, 41);
        const sigma1l = rotrSL(Eh, El, 14) ^ rotrSL(Eh, El, 18) ^ rotrBL(Eh, El, 41);
        const CHIh = Eh & Fh ^ ~Eh & Gh;
        const CHIl = El & Fl ^ ~El & Gl;
        const T1ll = add5L(Hl, sigma1l, CHIl, SHA512_Kl[i], SHA512_W_L[i]);
        const T1h = add5H(T1ll, Hh, sigma1h, CHIh, SHA512_Kh[i], SHA512_W_H[i]);
        const T1l = T1ll | 0;
        const sigma0h = rotrSH(Ah, Al, 28) ^ rotrBH(Ah, Al, 34) ^ rotrBH(Ah, Al, 39);
        const sigma0l = rotrSL(Ah, Al, 28) ^ rotrBL(Ah, Al, 34) ^ rotrBL(Ah, Al, 39);
        const MAJh = Ah & Bh ^ Ah & Ch ^ Bh & Ch;
        const MAJl = Al & Bl ^ Al & Cl ^ Bl & Cl;
        Hh = Gh | 0;
        Hl = Gl | 0;
        Gh = Fh | 0;
        Gl = Fl | 0;
        Fh = Eh | 0;
        Fl = El | 0;
        ({
          h: Eh,
          l: El
        } = add(Dh | 0, Dl | 0, T1h | 0, T1l | 0));
        Dh = Ch | 0;
        Dl = Cl | 0;
        Ch = Bh | 0;
        Cl = Bl | 0;
        Bh = Ah | 0;
        Bl = Al | 0;
        const All = add3L(T1l, sigma0l, MAJl);
        Ah = add3H(All, T1h, sigma0h, MAJh);
        Al = All | 0;
      }
      ({
        h: Ah,
        l: Al
      } = add(this.Ah | 0, this.Al | 0, Ah | 0, Al | 0));
      ({
        h: Bh,
        l: Bl
      } = add(this.Bh | 0, this.Bl | 0, Bh | 0, Bl | 0));
      ({
        h: Ch,
        l: Cl
      } = add(this.Ch | 0, this.Cl | 0, Ch | 0, Cl | 0));
      ({
        h: Dh,
        l: Dl
      } = add(this.Dh | 0, this.Dl | 0, Dh | 0, Dl | 0));
      ({
        h: Eh,
        l: El
      } = add(this.Eh | 0, this.El | 0, Eh | 0, El | 0));
      ({
        h: Fh,
        l: Fl
      } = add(this.Fh | 0, this.Fl | 0, Fh | 0, Fl | 0));
      ({
        h: Gh,
        l: Gl
      } = add(this.Gh | 0, this.Gl | 0, Gh | 0, Gl | 0));
      ({
        h: Hh,
        l: Hl
      } = add(this.Hh | 0, this.Hl | 0, Hh | 0, Hl | 0));
      this.set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl);
    }
    roundClean() {
      clean(SHA512_W_H, SHA512_W_L);
    }
    destroy() {
      clean(this.buffer);
      this.set(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }
  };
  var sha256 = /* @__PURE__ */createHasher(() => new SHA256());
  var sha512 = /* @__PURE__ */createHasher(() => new SHA512());

  // ../../node_modules/@noble/hashes/esm/sha256.js
  var sha2562 = sha256;

  // ../protocol/dist/opaqueKey.js
  var REGISTRY = /* @__PURE__ */new WeakMap();
  function opaqueOps(key) {
    return typeof key === "object" && key !== null ? REGISTRY.get(key) : void 0;
  }

  // ../../node_modules/@noble/ed25519/index.js
  var ed25519_exports = {};
  __export(ed25519_exports, {
    CURVE: () => ed25519_CURVE,
    ExtendedPoint: () => Point,
    Point: () => Point,
    etc: () => etc,
    getPublicKey: () => getPublicKey,
    getPublicKeyAsync: () => getPublicKeyAsync,
    sign: () => sign,
    signAsync: () => signAsync,
    utils: () => utils,
    verify: () => verify,
    verifyAsync: () => verifyAsync
  });
  var ed25519_CURVE = {
    p: 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffedn,
    n: 0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3edn,
    h: 8n,
    a: 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffecn,
    d: 0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3n,
    Gx: 0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51an,
    Gy: 0x6666666666666666666666666666666666666666666666666666666666666658n
  };
  var {
    p: P,
    n: N,
    Gx,
    Gy,
    a: _a,
    d: _d
  } = ed25519_CURVE;
  var h = 8n;
  var L = 32;
  var L2 = 64;
  var err = (m = "") => {
    throw new Error(m);
  };
  var isBig = n => typeof n === "bigint";
  var isStr = s => typeof s === "string";
  var isBytes2 = a => a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array";
  var abytes2 = (a, l) => !isBytes2(a) || typeof l === "number" && l > 0 && a.length !== l ? err("Uint8Array expected") : a;
  var u8n = len => new Uint8Array(len);
  var u8fr = buf => Uint8Array.from(buf);
  var padh = (n, pad) => n.toString(16).padStart(pad, "0");
  var bytesToHex = b => Array.from(abytes2(b)).map(e => padh(e, 2)).join("");
  var C = {
    _0: 48,
    _9: 57,
    A: 65,
    F: 70,
    a: 97,
    f: 102
  };
  var _ch = ch => {
    if (ch >= C._0 && ch <= C._9) return ch - C._0;
    if (ch >= C.A && ch <= C.F) return ch - (C.A - 10);
    if (ch >= C.a && ch <= C.f) return ch - (C.a - 10);
    return;
  };
  var hexToBytes = hex3 => {
    const e = "hex invalid";
    if (!isStr(hex3)) return err(e);
    const hl = hex3.length;
    const al = hl / 2;
    if (hl % 2) return err(e);
    const array = u8n(al);
    for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
      const n1 = _ch(hex3.charCodeAt(hi));
      const n2 = _ch(hex3.charCodeAt(hi + 1));
      if (n1 === void 0 || n2 === void 0) return err(e);
      array[ai] = n1 * 16 + n2;
    }
    return array;
  };
  var toU8 = (a, len) => abytes2(isStr(a) ? hexToBytes(a) : u8fr(abytes2(a)), len);
  var cr = () => globalThis?.crypto;
  var subtle = () => cr()?.subtle ?? err("crypto.subtle must be defined");
  var concatBytes = (...arrs) => {
    const r = u8n(arrs.reduce((sum, a) => sum + abytes2(a).length, 0));
    let pad = 0;
    arrs.forEach(a => {
      r.set(a, pad);
      pad += a.length;
    });
    return r;
  };
  var randomBytes = (len = L) => {
    const c = cr();
    return c.getRandomValues(u8n(len));
  };
  var big = BigInt;
  var arange = (n, min, max, msg = "bad number: out of range") => isBig(n) && min <= n && n < max ? n : err(msg);
  var M = (a, b = P) => {
    const r = a % b;
    return r >= 0n ? r : b + r;
  };
  var modN = a => M(a, N);
  var invert = (num, md) => {
    if (num === 0n || md <= 0n) err("no inverse n=" + num + " mod=" + md);
    let a = M(num, md),
      b = md,
      x = 0n,
      y = 1n,
      u = 1n,
      v = 0n;
    while (a !== 0n) {
      const q = b / a,
        r = b % a;
      const m = x - u * q,
        n = y - v * q;
      b = a, a = r, x = u, y = v, u = m, v = n;
    }
    return b === 1n ? M(x, md) : err("no inverse");
  };
  var callHash = name => {
    const fn = etc[name];
    if (typeof fn !== "function") err("hashes." + name + " not set");
    return fn;
  };
  var apoint = p => p instanceof Point ? p : err("Point expected");
  var B256 = 2n ** 256n;
  var _Point = class _Point {
    constructor(ex, ey, ez, et) {
      __publicField(this, "ex");
      __publicField(this, "ey");
      __publicField(this, "ez");
      __publicField(this, "et");
      const max = B256;
      this.ex = arange(ex, 0n, max);
      this.ey = arange(ey, 0n, max);
      this.ez = arange(ez, 1n, max);
      this.et = arange(et, 0n, max);
      Object.freeze(this);
    }
    static fromAffine(p) {
      return new _Point(p.x, p.y, 1n, M(p.x * p.y));
    }
    /** RFC8032 5.1.3: Uint8Array to Point. */
    static fromBytes(hex3, zip215 = false) {
      const d = _d;
      const normed = u8fr(abytes2(hex3, L));
      const lastByte = hex3[31];
      normed[31] = lastByte & ~128;
      const y = bytesToNumLE(normed);
      const max = zip215 ? B256 : P;
      arange(y, 0n, max);
      const y2 = M(y * y);
      const u = M(y2 - 1n);
      const v = M(d * y2 + 1n);
      let {
        isValid,
        value: x
      } = uvRatio(u, v);
      if (!isValid) err("bad point: y not sqrt");
      const isXOdd = (x & 1n) === 1n;
      const isLastByteOdd = (lastByte & 128) !== 0;
      if (!zip215 && x === 0n && isLastByteOdd) err("bad point: x==0, isLastByteOdd");
      if (isLastByteOdd !== isXOdd) x = M(-x);
      return new _Point(x, y, 1n, M(x * y));
    }
    /** Checks if the point is valid and on-curve. */
    assertValidity() {
      const a = _a;
      const d = _d;
      const p = this;
      if (p.is0()) throw new Error("bad point: ZERO");
      const {
        ex: X,
        ey: Y,
        ez: Z,
        et: T2
      } = p;
      const X2 = M(X * X);
      const Y2 = M(Y * Y);
      const Z2 = M(Z * Z);
      const Z4 = M(Z2 * Z2);
      const aX2 = M(X2 * a);
      const left = M(Z2 * M(aX2 + Y2));
      const right = M(Z4 + M(d * M(X2 * Y2)));
      if (left !== right) throw new Error("bad point: equation left != right (1)");
      const XY = M(X * Y);
      const ZT = M(Z * T2);
      if (XY !== ZT) throw new Error("bad point: equation left != right (2)");
      return this;
    }
    /** Equality check: compare points P&Q. */
    equals(other) {
      const {
        ex: X1,
        ey: Y1,
        ez: Z1
      } = this;
      const {
        ex: X2,
        ey: Y2,
        ez: Z2
      } = apoint(other);
      const X1Z2 = M(X1 * Z2);
      const X2Z1 = M(X2 * Z1);
      const Y1Z2 = M(Y1 * Z2);
      const Y2Z1 = M(Y2 * Z1);
      return X1Z2 === X2Z1 && Y1Z2 === Y2Z1;
    }
    is0() {
      return this.equals(I);
    }
    /** Flip point over y coordinate. */
    negate() {
      return new _Point(M(-this.ex), this.ey, this.ez, M(-this.et));
    }
    /** Point doubling. Complete formula. Cost: `4M + 4S + 1*a + 6add + 1*2`. */
    double() {
      const {
        ex: X1,
        ey: Y1,
        ez: Z1
      } = this;
      const a = _a;
      const A = M(X1 * X1);
      const B2 = M(Y1 * Y1);
      const C2 = M(2n * M(Z1 * Z1));
      const D3 = M(a * A);
      const x1y1 = X1 + Y1;
      const E = M(M(x1y1 * x1y1) - A - B2);
      const G2 = D3 + B2;
      const F2 = G2 - C2;
      const H = D3 - B2;
      const X3 = M(E * F2);
      const Y3 = M(G2 * H);
      const T3 = M(E * H);
      const Z3 = M(F2 * G2);
      return new _Point(X3, Y3, Z3, T3);
    }
    /** Point addition. Complete formula. Cost: `8M + 1*k + 8add + 1*2`. */
    add(other) {
      const {
        ex: X1,
        ey: Y1,
        ez: Z1,
        et: T1
      } = this;
      const {
        ex: X2,
        ey: Y2,
        ez: Z2,
        et: T2
      } = apoint(other);
      const a = _a;
      const d = _d;
      const A = M(X1 * X2);
      const B2 = M(Y1 * Y2);
      const C2 = M(T1 * d * T2);
      const D3 = M(Z1 * Z2);
      const E = M((X1 + Y1) * (X2 + Y2) - A - B2);
      const F2 = M(D3 - C2);
      const G2 = M(D3 + C2);
      const H = M(B2 - a * A);
      const X3 = M(E * F2);
      const Y3 = M(G2 * H);
      const T3 = M(E * H);
      const Z3 = M(F2 * G2);
      return new _Point(X3, Y3, Z3, T3);
    }
    /**
     * Point-by-scalar multiplication. Scalar must be in range 1 <= n < CURVE.n.
     * Uses {@link wNAF} for base point.
     * Uses fake point to mitigate side-channel leakage.
     * @param n scalar by which point is multiplied
     * @param safe safe mode guards against timing attacks; unsafe mode is faster
     */
    multiply(n, safe = true) {
      if (!safe && (n === 0n || this.is0())) return I;
      arange(n, 1n, N);
      if (n === 1n) return this;
      if (this.equals(G)) return wNAF(n).p;
      let p = I;
      let f = G;
      for (let d = this; n > 0n; d = d.double(), n = n >> 1n) {
        if (n & 1n) p = p.add(d);else if (safe) f = f.add(d);
      }
      return p;
    }
    /** Convert point to 2d xy affine point. (X, Y, Z) ∋ (x=X/Z, y=Y/Z) */
    toAffine() {
      const {
        ex: x,
        ey: y,
        ez: z
      } = this;
      if (this.equals(I)) return {
        x: 0n,
        y: 1n
      };
      const iz = invert(z, P);
      if (M(z * iz) !== 1n) err("invalid inverse");
      return {
        x: M(x * iz),
        y: M(y * iz)
      };
    }
    toBytes() {
      const {
        x,
        y
      } = this.assertValidity().toAffine();
      const b = numTo32bLE(y);
      b[31] = b[31] | (x & 1n ? 128 : 0);
      return b;
    }
    toHex() {
      return bytesToHex(this.toBytes());
    }
    // encode to hex string
    clearCofactor() {
      return this.multiply(big(h), false);
    }
    isSmallOrder() {
      return this.clearCofactor().is0();
    }
    isTorsionFree() {
      let p = this.multiply(N / 2n, false).double();
      if (N % 2n) p = p.add(this);
      return p.is0();
    }
    static fromHex(hex3, zip215) {
      return _Point.fromBytes(toU8(hex3), zip215);
    }
    get x() {
      return this.toAffine().x;
    }
    get y() {
      return this.toAffine().y;
    }
    toRawBytes() {
      return this.toBytes();
    }
  };
  __publicField(_Point, "BASE");
  __publicField(_Point, "ZERO");
  var Point = _Point;
  var G = new Point(Gx, Gy, 1n, M(Gx * Gy));
  var I = new Point(0n, 1n, 1n, 0n);
  Point.BASE = G;
  Point.ZERO = I;
  var numTo32bLE = num => hexToBytes(padh(arange(num, 0n, B256), L2)).reverse();
  var bytesToNumLE = b => big("0x" + bytesToHex(u8fr(abytes2(b)).reverse()));
  var pow2 = (x, power) => {
    let r = x;
    while (power-- > 0n) {
      r *= r;
      r %= P;
    }
    return r;
  };
  var pow_2_252_3 = x => {
    const x2 = x * x % P;
    const b2 = x2 * x % P;
    const b4 = pow2(b2, 2n) * b2 % P;
    const b5 = pow2(b4, 1n) * x % P;
    const b10 = pow2(b5, 5n) * b5 % P;
    const b20 = pow2(b10, 10n) * b10 % P;
    const b40 = pow2(b20, 20n) * b20 % P;
    const b80 = pow2(b40, 40n) * b40 % P;
    const b160 = pow2(b80, 80n) * b80 % P;
    const b240 = pow2(b160, 80n) * b80 % P;
    const b250 = pow2(b240, 10n) * b10 % P;
    const pow_p_5_8 = pow2(b250, 2n) * x % P;
    return {
      pow_p_5_8,
      b2
    };
  };
  var RM1 = 0x2b8324804fc1df0b2b4d00993dfbd7a72f431806ad2fe478c4ee1b274a0ea0b0n;
  var uvRatio = (u, v) => {
    const v3 = M(v * v * v);
    const v7 = M(v3 * v3 * v);
    const pow = pow_2_252_3(u * v7).pow_p_5_8;
    let x = M(u * v3 * pow);
    const vx2 = M(v * x * x);
    const root1 = x;
    const root2 = M(x * RM1);
    const useRoot1 = vx2 === u;
    const useRoot2 = vx2 === M(-u);
    const noRoot = vx2 === M(-u * RM1);
    if (useRoot1) x = root1;
    if (useRoot2 || noRoot) x = root2;
    if ((M(x) & 1n) === 1n) x = M(-x);
    return {
      isValid: useRoot1 || useRoot2,
      value: x
    };
  };
  var modL_LE = hash => modN(bytesToNumLE(hash));
  var sha512a = (...m) => etc.sha512Async(...m);
  var sha512s = (...m) => callHash("sha512Sync")(...m);
  var hash2extK = hashed => {
    const head = hashed.slice(0, L);
    head[0] = head[0] & 248;
    head[31] = head[31] & 127;
    head[31] = head[31] | 64;
    const prefix = hashed.slice(L, L2);
    const scalar = modL_LE(head);
    const point = G.multiply(scalar);
    const pointBytes = point.toBytes();
    return {
      head,
      prefix,
      scalar,
      point,
      pointBytes
    };
  };
  var getExtendedPublicKeyAsync = priv => sha512a(toU8(priv, L)).then(hash2extK);
  var getExtendedPublicKey = priv => hash2extK(sha512s(toU8(priv, L)));
  var getPublicKeyAsync = priv => getExtendedPublicKeyAsync(priv).then(p => p.pointBytes);
  var getPublicKey = priv => getExtendedPublicKey(priv).pointBytes;
  var hashFinishA = res => sha512a(res.hashable).then(res.finish);
  var hashFinishS = res => res.finish(sha512s(res.hashable));
  var _sign = (e, rBytes, msg) => {
    const {
      pointBytes: P2,
      scalar: s
    } = e;
    const r = modL_LE(rBytes);
    const R2 = G.multiply(r).toBytes();
    const hashable = concatBytes(R2, P2, msg);
    const finish = hashed => {
      const S = modN(r + modL_LE(hashed) * s);
      return abytes2(concatBytes(R2, numTo32bLE(S)), L2);
    };
    return {
      hashable,
      finish
    };
  };
  var signAsync = async (msg, privKey) => {
    const m = toU8(msg);
    const e = await getExtendedPublicKeyAsync(privKey);
    const rBytes = await sha512a(e.prefix, m);
    return hashFinishA(_sign(e, rBytes, m));
  };
  var sign = (msg, privKey) => {
    const m = toU8(msg);
    const e = getExtendedPublicKey(privKey);
    const rBytes = sha512s(e.prefix, m);
    return hashFinishS(_sign(e, rBytes, m));
  };
  var veriOpts = {
    zip215: true
  };
  var _verify = (sig, msg, pub, opts = veriOpts) => {
    sig = toU8(sig, L2);
    msg = toU8(msg);
    pub = toU8(pub, L);
    const {
      zip215
    } = opts;
    let A;
    let R2;
    let s;
    let SB;
    let hashable = Uint8Array.of();
    try {
      A = Point.fromHex(pub, zip215);
      R2 = Point.fromHex(sig.slice(0, L), zip215);
      s = bytesToNumLE(sig.slice(L, L2));
      SB = G.multiply(s, false);
      hashable = concatBytes(R2.toBytes(), A.toBytes(), msg);
    } catch (error) {}
    const finish = hashed => {
      if (SB == null) return false;
      if (!zip215 && A.isSmallOrder()) return false;
      const k = modL_LE(hashed);
      const RkA = R2.add(A.multiply(k, false));
      return RkA.add(SB.negate()).clearCofactor().is0();
    };
    return {
      hashable,
      finish
    };
  };
  var verifyAsync = async (s, m, p, opts = veriOpts) => hashFinishA(_verify(s, m, p, opts));
  var verify = (s, m, p, opts = veriOpts) => hashFinishS(_verify(s, m, p, opts));
  var etc = {
    sha512Async: async (...messages) => {
      const s = subtle();
      const m = concatBytes(...messages);
      return u8n(await s.digest("SHA-512", m.buffer));
    },
    sha512Sync: void 0,
    bytesToHex,
    hexToBytes,
    concatBytes,
    mod: M,
    invert,
    randomBytes
  };
  var utils = {
    getExtendedPublicKeyAsync,
    getExtendedPublicKey,
    randomPrivateKey: () => randomBytes(L),
    precompute: (w = 8, p = G) => {
      p.multiply(3n);
      w;
      return p;
    }
    // no-op
  };
  var W = 8;
  var scalarBits = 256;
  var pwindows = Math.ceil(scalarBits / W) + 1;
  var pwindowSize = 2 ** (W - 1);
  var precompute = () => {
    const points = [];
    let p = G;
    let b = p;
    for (let w = 0; w < pwindows; w++) {
      b = p;
      points.push(b);
      for (let i = 1; i < pwindowSize; i++) {
        b = b.add(p);
        points.push(b);
      }
      p = b.double();
    }
    return points;
  };
  var Gpows = void 0;
  var ctneg = (cnd, p) => {
    const n = p.negate();
    return cnd ? n : p;
  };
  var wNAF = n => {
    const comp = Gpows || (Gpows = precompute());
    let p = I;
    let f = G;
    const pow_2_w = 2 ** W;
    const maxNum = pow_2_w;
    const mask = big(pow_2_w - 1);
    const shiftBy = big(W);
    for (let w = 0; w < pwindows; w++) {
      let wbits = Number(n & mask);
      n = n >> shiftBy;
      if (wbits > pwindowSize) {
        wbits -= maxNum;
        n += 1n;
      }
      const off = w * pwindowSize;
      const offF = off;
      const offP = off + Math.abs(wbits) - 1;
      const isEven = w % 2 !== 0;
      const isNeg = wbits < 0;
      if (wbits === 0) {
        f = f.add(ctneg(isEven, comp[offF]));
      } else {
        p = p.add(ctneg(isNeg, comp[offP]));
      }
    }
    return {
      p,
      f
    };
  };

  // ../../node_modules/@noble/hashes/esm/sha512.js
  var sha5122 = sha512;

  // ../protocol/dist/edSync.js
  etc.sha512Sync = (...m) => sha5122(etc.concatBytes(...m));
  var KEY_VERDICT = /* @__PURE__ */new Map();
  var KEY_VERDICT_MAX = 512;
  function isAcceptableEd25519PublicKey(pub) {
    let bytes;
    try {
      bytes = typeof pub === "string" ? etc.hexToBytes(pub) : pub;
    } catch {
      return false;
    }
    if (bytes.length !== 32) return false;
    const id2 = etc.bytesToHex(bytes);
    const known = KEY_VERDICT.get(id2);
    if (known !== void 0) return known;
    let ok;
    try {
      ok = !Point.fromBytes(bytes, false).isSmallOrder();
    } catch {
      ok = false;
    }
    if (KEY_VERDICT.size >= KEY_VERDICT_MAX) {
      const oldest = KEY_VERDICT.keys().next().value;
      if (oldest !== void 0) KEY_VERDICT.delete(oldest);
    }
    KEY_VERDICT.set(id2, ok);
    return ok;
  }
  function pubBytesOf(pub) {
    return typeof pub === "string" ? etc.hexToBytes(pub) : pub;
  }
  var asBytes = v => typeof v === "string" ? etc.hexToBytes(v) : v;
  var VERIFIED = /* @__PURE__ */new Map();
  var VERIFIED_MAX = 2048;
  var REJECTED = /* @__PURE__ */new Map();
  var REJECTED_MAX = 256;
  function tripleKey(sig, msg, pub) {
    let out = `${sig.length}.${pub.length}.`;
    const chunk = 4096;
    for (const b of [sig, pub, msg]) {
      for (let i = 0; i < b.length; i += chunk) {
        out += String.fromCharCode.apply(null, b.subarray(i, i + chunk));
      }
    }
    return out;
  }
  function remember(key) {
    if (VERIFIED.size >= VERIFIED_MAX) {
      const oldest = VERIFIED.keys().next().value;
      if (oldest !== void 0) VERIFIED.delete(oldest);
    }
    VERIFIED.set(key, true);
  }
  function rememberRejected(key) {
    if (REJECTED.size >= REJECTED_MAX) {
      const oldest = REJECTED.keys().next().value;
      if (oldest !== void 0) REJECTED.delete(oldest);
    }
    REJECTED.set(key, true);
  }
  var L3 = ed25519_CURVE.n;
  function leNumber(b) {
    let n = 0n;
    for (let i = b.length - 1; i >= 0; i--) n = n << 8n | BigInt(b[i]);
    return n;
  }
  function strictVerify(sig, msg, pub) {
    if (sig.length !== 64 || pub.length !== 32) return false;
    try {
      const A = Point.fromHex(pub, false);
      if (A.isSmallOrder()) return false;
      const rBytes = sig.subarray(0, 32);
      const R2 = Point.fromHex(rBytes, false);
      const S = leNumber(sig.subarray(32));
      if (S >= L3) return false;
      const k = etc.mod(leNumber(sha5122(etc.concatBytes(rBytes, pub, msg))), L3);
      const sB = S === 0n ? Point.ZERO : Point.BASE.multiply(S);
      return sB.equals(R2.add(A.multiply(k, false)));
    } catch {
      return false;
    }
  }
  function safeVerify(sig, msg, pub) {
    try {
      const pubBytes = pubBytesOf(pub);
      if (!isAcceptableEd25519PublicKey(pubBytes)) return false;
      const sigBytes = asBytes(sig);
      const msgBytes = asBytes(msg);
      const key = tripleKey(sigBytes, msgBytes, pubBytes);
      if (VERIFIED.has(key)) return true;
      if (REJECTED.has(key)) return false;
      const ok = strictVerify(sigBytes, msgBytes, pubBytes);
      if (ok) remember(key);else rememberRejected(key);
      return ok;
    } catch {
      return false;
    }
  }
  function opaqueSign(msg, priv) {
    const ops = opaqueOps(priv);
    if (!ops) return sign(msg, priv);
    return ops.sign(asBytes(msg));
  }
  var edHardened = new Proxy(ed25519_exports, {
    get(target, prop, receiver) {
      if (prop === "verify") return safeVerify;
      if (prop === "verifyAsync") {
        return async (sig, msg, pub) => safeVerify(sig, msg, pub);
      }
      if (prop === "sign") return opaqueSign;
      if (prop === "signAsync") return async (msg, priv) => opaqueSign(msg, priv);
      if (prop === "getPublicKey") {
        return priv => {
          const ops = opaqueOps(priv);
          return ops ? ops.publicKey : getPublicKey(priv);
        };
      }
      return Reflect.get(target, prop, receiver);
    }
  });

  // ../protocol/dist/keys.js
  var DNS_LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
  var DNS_LABEL_RE = new RegExp(`^${DNS_LABEL}$`);
  var ACCOUNT_ZONE_RE = new RegExp(`^(?=.{3,253}$)${DNS_LABEL}(?:\\.${DNS_LABEL})+$`);

  // ../protocol/dist/keyfile.js
  var KEYFILE_ARGON_MAX = {
    m: 1 << 20,
    t: 10,
    p: 16
  };

  // ../protocol/dist/canonicalBase.js
  function resolveMsgSigner(signer2) {
    return typeof signer2 === "function" ? signer2 : msg => edHardened.sign(msg, signer2.privateKey);
  }
  function hex(b) {
    let s = "";
    for (const x of b) s += x.toString(16).padStart(2, "0");
    return s;
  }
  function legacyFieldGuard(name, value) {
    for (let i = 0; i < value.length; i++) {
      const c = value.charCodeAt(i);
      if (c === 124) {
        throw new Error(`canonical-bytes field "${name}" contains separator '|' at index ${i}`);
      }
      if (c <= 31 || c === 127) {
        throw new Error(`canonical-bytes field "${name}" contains control char 0x${c.toString(16)} at index ${i}`);
      }
    }
  }

  // ../protocol/dist/installBlob.js
  var TAG_AUTH_CODE = "flagship/auth-code/v1";
  var TAG_INSTALL_BLOB = "flagship/install-blob/v1";
  function canonicalAuthCode(c) {
    legacyFieldGuard("serial", c.serial);
    legacyFieldGuard("username", c.username);
    legacyFieldGuard("serverName", c.serverName);
    legacyFieldGuard("serverDomain", c.serverDomain);
    const parts = [TAG_AUTH_CODE, c.version, c.serial, c.username, c.serverName, c.serverDomain, hex(c.delegatedPubKey), hex(c.userPubKey), c.issuedAt, c.expiresAt];
    if (c.adminRootPubKey !== void 0) {
      parts.push(`ar=${hex(c.adminRootPubKey)}`);
    }
    return new TextEncoder().encode(parts.join("|"));
  }
  function canonicalInstallBlob(b) {
    legacyFieldGuard("serverDomain", b.serverDomain);
    legacyFieldGuard("username", b.username);
    legacyFieldGuard("serverName", b.serverName);
    legacyFieldGuard("registrationUrl", b.registrationUrl);
    legacyFieldGuard("authCode.serial", b.authCode.serial);
    legacyFieldGuard("installerGitRef", b.installerGitRef);
    const parts = [TAG_INSTALL_BLOB, b.version, b.serverDomain, b.username, b.serverName, hex(b.phoneDelegatedPubKey), b.registrationUrl, b.authCode.serial, hex(b.authCode.userPubKey), hex(b.authCodeUserSignature), b.installerGitRef, hex(b.rckPubKey)];
    if (b.bootUnlockMode !== void 0) parts.push(b.bootUnlockMode);
    if (b.diskEncryption !== void 0) {
      parts.push(`de=${b.diskEncryption}`);
    }
    return new TextEncoder().encode(parts.join("|"));
  }
  function installBlobDigest(b) {
    const parts = [canonicalInstallBlob(b), canonicalAuthCode(b.authCode)];
    const out = sha256.create();
    for (const p of parts) out.update(new TextEncoder().encode(`${p.length}|`)).update(p);
    return hex(out.digest());
  }

  // ../protocol/dist/provisioning.js
  var PROVISION_PHASES = ["boot", "cloned", "deps", "built", "identity", "registered", "tunnel-online",
  // ---- ACME sub-phases (daemon channel) ----
  "acme-order", "dns01-publish-attempt", "dns01-publish-ok", "dns01-propagation-wait", "tlsalpn-served", "acme-validating",
  // ------------------------------------------
  "cert-issued", "ready", "failed"];
  var ACME_PROVISION_SUBPHASES = ["acme-order", "dns01-publish-attempt", "dns01-publish-ok", "dns01-propagation-wait", "tlsalpn-served", "acme-validating"];
  var DAEMON_PROVISION_PHASES = ["tunnel-online", ...ACME_PROVISION_SUBPHASES, "cert-issued", "ready", "failed"];

  // ../protocol/dist/deviceCapability.js
  var DEVICE_SCOPES = ["browse", "install-service", "vibe-code", "add-device", "manage-services", "revoke-others", "demo-provision", "admin", "view-directory"];
  var DEVICE_SCOPE_INDEX = new Map(DEVICE_SCOPES.map((s, i) => [s, i]));

  // ../protocol/dist/watchDelegate.js
  var DELEGATE_SCOPES = ["boot-approval"];
  var DELEGATE_SCOPE_INDEX = new Map(DELEGATE_SCOPES.map((s, i) => [s, i]));

  // ../protocol/dist/marketplace.js
  var MARKETPLACE_BUNDLE_MAX_BYTES = 20 * 1024 * 1024;

  // ../protocol/dist/marketplaceBundle.js
  var MARKETPLACE_BUNDLE_MAX_DECODED_BYTES = 64 * 1024 * 1024;

  // ../../node_modules/@noble/curves/node_modules/@noble/hashes/utils.js
  function isBytes3(a) {
    return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
  }
  function anumber(n, title = "") {
    if (typeof n !== "number") {
      const prefix = title && `"${title}" `;
      throw new TypeError(`${prefix}expected number, got ${typeof n}`);
    }
    if (!Number.isSafeInteger(n) || n < 0) {
      const prefix = title && `"${title}" `;
      throw new RangeError(`${prefix}expected integer >= 0, got ${n}`);
    }
  }
  function abytes3(value, length, title = "") {
    const bytes = isBytes3(value);
    const len = value?.length;
    const needsLen = length !== void 0;
    if (!bytes || needsLen && len !== length) {
      const prefix = title && `"${title}" `;
      const ofLen = needsLen ? ` of length ${length}` : "";
      const got = bytes ? `length=${len}` : `type=${typeof value}`;
      const message = prefix + "expected Uint8Array" + ofLen + ", got " + got;
      if (!bytes) throw new TypeError(message);
      throw new RangeError(message);
    }
    return value;
  }
  function aexists2(instance, checkFinished = true) {
    if (instance.destroyed) throw new Error("Hash instance has been destroyed");
    if (checkFinished && instance.finished) throw new Error("Hash#digest() has already been called");
  }
  function aoutput2(out, instance) {
    abytes3(out, void 0, "digestInto() output");
    const min = instance.outputLen;
    if (out.length < min) {
      throw new RangeError('"digestInto() output" expected to be of length >=' + min);
    }
  }
  function clean2(...arrays) {
    for (let i = 0; i < arrays.length; i++) {
      arrays[i].fill(0);
    }
  }
  function createView2(arr) {
    return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
  }
  var hasHexBuiltin = /* @__PURE__ */(() =>
  // @ts-ignore
  typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function")();
  var hexes = /* @__PURE__ */Array.from({
    length: 256
  }, (_, i) => i.toString(16).padStart(2, "0"));
  function bytesToHex2(bytes) {
    abytes3(bytes);
    if (hasHexBuiltin) return bytes.toHex();
    let hex3 = "";
    for (let i = 0; i < bytes.length; i++) {
      hex3 += hexes[bytes[i]];
    }
    return hex3;
  }
  var asciis = {
    _0: 48,
    _9: 57,
    A: 65,
    F: 70,
    a: 97,
    f: 102
  };
  function asciiToBase16(ch) {
    if (ch >= asciis._0 && ch <= asciis._9) return ch - asciis._0;
    if (ch >= asciis.A && ch <= asciis.F) return ch - (asciis.A - 10);
    if (ch >= asciis.a && ch <= asciis.f) return ch - (asciis.a - 10);
    return;
  }
  function hexToBytes2(hex3) {
    if (typeof hex3 !== "string") throw new TypeError("hex string expected, got " + typeof hex3);
    if (hasHexBuiltin) {
      try {
        return Uint8Array.fromHex(hex3);
      } catch (error) {
        if (error instanceof SyntaxError) throw new RangeError(error.message);
        throw error;
      }
    }
    const hl = hex3.length;
    const al = hl / 2;
    if (hl % 2) throw new RangeError("hex string expected, got unpadded hex of length " + hl);
    const array = new Uint8Array(al);
    for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
      const n1 = asciiToBase16(hex3.charCodeAt(hi));
      const n2 = asciiToBase16(hex3.charCodeAt(hi + 1));
      if (n1 === void 0 || n2 === void 0) {
        const char = hex3[hi] + hex3[hi + 1];
        throw new RangeError('hex string expected, got non-hex character "' + char + '" at index ' + hi);
      }
      array[ai] = n1 * 16 + n2;
    }
    return array;
  }
  function concatBytes2(...arrays) {
    let sum = 0;
    for (let i = 0; i < arrays.length; i++) {
      const a = arrays[i];
      abytes3(a);
      sum += a.length;
    }
    const res = new Uint8Array(sum);
    for (let i = 0, pad = 0; i < arrays.length; i++) {
      const a = arrays[i];
      res.set(a, pad);
      pad += a.length;
    }
    return res;
  }
  function createHasher2(hashCons, info = {}) {
    const hashC = (msg, opts) => hashCons(opts).update(msg).digest();
    const tmp = hashCons(void 0);
    hashC.outputLen = tmp.outputLen;
    hashC.blockLen = tmp.blockLen;
    hashC.canXOF = tmp.canXOF;
    hashC.create = opts => hashCons(opts);
    Object.assign(hashC, info);
    return Object.freeze(hashC);
  }
  function randomBytes2(bytesLength = 32) {
    anumber(bytesLength, "bytesLength");
    const cr2 = typeof globalThis === "object" ? globalThis.crypto : null;
    if (typeof cr2?.getRandomValues !== "function") throw new Error("crypto.getRandomValues must be defined");
    if (bytesLength > 65536) throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
    return cr2.getRandomValues(new Uint8Array(bytesLength));
  }
  var oidNist = suffix => ({
    // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
    // Larger suffix values would need base-128 OID encoding and a different length byte.
    oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
  });

  // ../../node_modules/@noble/curves/node_modules/@noble/hashes/_md.js
  var HashMD2 = class {
    constructor(blockLen, outputLen, padOffset, isLE2) {
      __publicField(this, "blockLen");
      __publicField(this, "outputLen");
      __publicField(this, "canXOF", false);
      __publicField(this, "padOffset");
      __publicField(this, "isLE");
      // For partial updates less than block size
      __publicField(this, "buffer");
      __publicField(this, "view");
      __publicField(this, "finished", false);
      __publicField(this, "length", 0);
      __publicField(this, "pos", 0);
      __publicField(this, "destroyed", false);
      this.blockLen = blockLen;
      this.outputLen = outputLen;
      this.padOffset = padOffset;
      this.isLE = isLE2;
      this.buffer = new Uint8Array(blockLen);
      this.view = createView2(this.buffer);
    }
    update(data) {
      aexists2(this);
      abytes3(data);
      const {
        view,
        buffer,
        blockLen
      } = this;
      const len = data.length;
      for (let pos = 0; pos < len;) {
        const take = Math.min(blockLen - this.pos, len - pos);
        if (take === blockLen) {
          const dataView = createView2(data);
          for (; blockLen <= len - pos; pos += blockLen) this.process(dataView, pos);
          continue;
        }
        buffer.set(data.subarray(pos, pos + take), this.pos);
        this.pos += take;
        pos += take;
        if (this.pos === blockLen) {
          this.process(view, 0);
          this.pos = 0;
        }
      }
      this.length += data.length;
      this.roundClean();
      return this;
    }
    digestInto(out) {
      aexists2(this);
      aoutput2(out, this);
      this.finished = true;
      const {
        buffer,
        view,
        blockLen,
        isLE: isLE2
      } = this;
      let {
        pos
      } = this;
      buffer[pos++] = 128;
      clean2(this.buffer.subarray(pos));
      if (this.padOffset > blockLen - pos) {
        this.process(view, 0);
        pos = 0;
      }
      for (let i = pos; i < blockLen; i++) buffer[i] = 0;
      view.setBigUint64(blockLen - 8, BigInt(this.length * 8), isLE2);
      this.process(view, 0);
      const oview = createView2(out);
      const len = this.outputLen;
      if (len % 4) throw new Error("_sha2: outputLen must be aligned to 32bit");
      const outLen = len / 4;
      const state = this.get();
      if (outLen > state.length) throw new Error("_sha2: outputLen bigger than state");
      for (let i = 0; i < outLen; i++) oview.setUint32(4 * i, state[i], isLE2);
    }
    digest() {
      const {
        buffer,
        outputLen
      } = this;
      this.digestInto(buffer);
      const res = buffer.slice(0, outputLen);
      this.destroy();
      return res;
    }
    _cloneInto(to) {
      to || (to = new this.constructor());
      to.set(...this.get());
      const {
        blockLen,
        buffer,
        length,
        finished,
        destroyed,
        pos
      } = this;
      to.destroyed = destroyed;
      to.finished = finished;
      to.length = length;
      to.pos = pos;
      if (length % blockLen) to.buffer.set(buffer);
      return to;
    }
    clone() {
      return this._cloneInto();
    }
  };
  var SHA512_IV2 = /* @__PURE__ */Uint32Array.from([1779033703, 4089235720, 3144134277, 2227873595, 1013904242, 4271175723, 2773480762, 1595750129, 1359893119, 2917565137, 2600822924, 725511199, 528734635, 4215389547, 1541459225, 327033209]);

  // ../../node_modules/@noble/curves/node_modules/@noble/hashes/_u64.js
  var U32_MASK642 = /* @__PURE__ */BigInt(2 ** 32 - 1);
  var _32n2 = /* @__PURE__ */BigInt(32);
  function fromBig2(n, le = false) {
    if (le) return {
      h: Number(n & U32_MASK642),
      l: Number(n >> _32n2 & U32_MASK642)
    };
    return {
      h: Number(n >> _32n2 & U32_MASK642) | 0,
      l: Number(n & U32_MASK642) | 0
    };
  }
  function split2(lst, le = false) {
    const len = lst.length;
    let Ah = new Uint32Array(len);
    let Al = new Uint32Array(len);
    for (let i = 0; i < len; i++) {
      const {
        h: h2,
        l
      } = fromBig2(lst[i], le);
      [Ah[i], Al[i]] = [h2, l];
    }
    return [Ah, Al];
  }
  var shrSH2 = (h2, _l, s) => h2 >>> s;
  var shrSL2 = (h2, l, s) => h2 << 32 - s | l >>> s;
  var rotrSH2 = (h2, l, s) => h2 >>> s | l << 32 - s;
  var rotrSL2 = (h2, l, s) => h2 << 32 - s | l >>> s;
  var rotrBH2 = (h2, l, s) => h2 << 64 - s | l >>> s - 32;
  var rotrBL2 = (h2, l, s) => h2 >>> s - 32 | l << 64 - s;
  function add2(Ah, Al, Bh, Bl) {
    const l = (Al >>> 0) + (Bl >>> 0);
    return {
      h: Ah + Bh + (l / 2 ** 32 | 0) | 0,
      l: l | 0
    };
  }
  var add3L2 = (Al, Bl, Cl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0);
  var add3H2 = (low, Ah, Bh, Ch) => Ah + Bh + Ch + (low / 2 ** 32 | 0) | 0;
  var add4L2 = (Al, Bl, Cl, Dl) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0);
  var add4H2 = (low, Ah, Bh, Ch, Dh) => Ah + Bh + Ch + Dh + (low / 2 ** 32 | 0) | 0;
  var add5L2 = (Al, Bl, Cl, Dl, El) => (Al >>> 0) + (Bl >>> 0) + (Cl >>> 0) + (Dl >>> 0) + (El >>> 0);
  var add5H2 = (low, Ah, Bh, Ch, Dh, Eh) => Ah + Bh + Ch + Dh + Eh + (low / 2 ** 32 | 0) | 0;

  // ../../node_modules/@noble/curves/node_modules/@noble/hashes/sha2.js
  var K5122 = /* @__PURE__ */(() => split2(["0x428a2f98d728ae22", "0x7137449123ef65cd", "0xb5c0fbcfec4d3b2f", "0xe9b5dba58189dbbc", "0x3956c25bf348b538", "0x59f111f1b605d019", "0x923f82a4af194f9b", "0xab1c5ed5da6d8118", "0xd807aa98a3030242", "0x12835b0145706fbe", "0x243185be4ee4b28c", "0x550c7dc3d5ffb4e2", "0x72be5d74f27b896f", "0x80deb1fe3b1696b1", "0x9bdc06a725c71235", "0xc19bf174cf692694", "0xe49b69c19ef14ad2", "0xefbe4786384f25e3", "0x0fc19dc68b8cd5b5", "0x240ca1cc77ac9c65", "0x2de92c6f592b0275", "0x4a7484aa6ea6e483", "0x5cb0a9dcbd41fbd4", "0x76f988da831153b5", "0x983e5152ee66dfab", "0xa831c66d2db43210", "0xb00327c898fb213f", "0xbf597fc7beef0ee4", "0xc6e00bf33da88fc2", "0xd5a79147930aa725", "0x06ca6351e003826f", "0x142929670a0e6e70", "0x27b70a8546d22ffc", "0x2e1b21385c26c926", "0x4d2c6dfc5ac42aed", "0x53380d139d95b3df", "0x650a73548baf63de", "0x766a0abb3c77b2a8", "0x81c2c92e47edaee6", "0x92722c851482353b", "0xa2bfe8a14cf10364", "0xa81a664bbc423001", "0xc24b8b70d0f89791", "0xc76c51a30654be30", "0xd192e819d6ef5218", "0xd69906245565a910", "0xf40e35855771202a", "0x106aa07032bbd1b8", "0x19a4c116b8d2d0c8", "0x1e376c085141ab53", "0x2748774cdf8eeb99", "0x34b0bcb5e19b48a8", "0x391c0cb3c5c95a63", "0x4ed8aa4ae3418acb", "0x5b9cca4f7763e373", "0x682e6ff3d6b2b8a3", "0x748f82ee5defb2fc", "0x78a5636f43172f60", "0x84c87814a1f0ab72", "0x8cc702081a6439ec", "0x90befffa23631e28", "0xa4506cebde82bde9", "0xbef9a3f7b2c67915", "0xc67178f2e372532b", "0xca273eceea26619c", "0xd186b8c721c0c207", "0xeada7dd6cde0eb1e", "0xf57d4f7fee6ed178", "0x06f067aa72176fba", "0x0a637dc5a2c898a6", "0x113f9804bef90dae", "0x1b710b35131c471b", "0x28db77f523047d84", "0x32caab7b40c72493", "0x3c9ebe0a15c9bebc", "0x431d67c49c100d4c", "0x4cc5d4becb3e42b6", "0x597f299cfc657e2a", "0x5fcb6fab3ad6faec", "0x6c44198c4a475817"].map(n => BigInt(n))))();
  var SHA512_Kh2 = /* @__PURE__ */(() => K5122[0])();
  var SHA512_Kl2 = /* @__PURE__ */(() => K5122[1])();
  var SHA512_W_H2 = /* @__PURE__ */new Uint32Array(80);
  var SHA512_W_L2 = /* @__PURE__ */new Uint32Array(80);
  var SHA2_64B = class extends HashMD2 {
    constructor(outputLen) {
      super(128, outputLen, 16, false);
    }
    // prettier-ignore
    get() {
      const {
        Ah,
        Al,
        Bh,
        Bl,
        Ch,
        Cl,
        Dh,
        Dl,
        Eh,
        El,
        Fh,
        Fl,
        Gh,
        Gl,
        Hh,
        Hl
      } = this;
      return [Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl];
    }
    // prettier-ignore
    set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl) {
      this.Ah = Ah | 0;
      this.Al = Al | 0;
      this.Bh = Bh | 0;
      this.Bl = Bl | 0;
      this.Ch = Ch | 0;
      this.Cl = Cl | 0;
      this.Dh = Dh | 0;
      this.Dl = Dl | 0;
      this.Eh = Eh | 0;
      this.El = El | 0;
      this.Fh = Fh | 0;
      this.Fl = Fl | 0;
      this.Gh = Gh | 0;
      this.Gl = Gl | 0;
      this.Hh = Hh | 0;
      this.Hl = Hl | 0;
    }
    process(view, offset) {
      for (let i = 0; i < 16; i++, offset += 4) {
        SHA512_W_H2[i] = view.getUint32(offset);
        SHA512_W_L2[i] = view.getUint32(offset += 4);
      }
      for (let i = 16; i < 80; i++) {
        const W15h = SHA512_W_H2[i - 15] | 0;
        const W15l = SHA512_W_L2[i - 15] | 0;
        const s0h = rotrSH2(W15h, W15l, 1) ^ rotrSH2(W15h, W15l, 8) ^ shrSH2(W15h, W15l, 7);
        const s0l = rotrSL2(W15h, W15l, 1) ^ rotrSL2(W15h, W15l, 8) ^ shrSL2(W15h, W15l, 7);
        const W2h = SHA512_W_H2[i - 2] | 0;
        const W2l = SHA512_W_L2[i - 2] | 0;
        const s1h = rotrSH2(W2h, W2l, 19) ^ rotrBH2(W2h, W2l, 61) ^ shrSH2(W2h, W2l, 6);
        const s1l = rotrSL2(W2h, W2l, 19) ^ rotrBL2(W2h, W2l, 61) ^ shrSL2(W2h, W2l, 6);
        const SUMl = add4L2(s0l, s1l, SHA512_W_L2[i - 7], SHA512_W_L2[i - 16]);
        const SUMh = add4H2(SUMl, s0h, s1h, SHA512_W_H2[i - 7], SHA512_W_H2[i - 16]);
        SHA512_W_H2[i] = SUMh | 0;
        SHA512_W_L2[i] = SUMl | 0;
      }
      let {
        Ah,
        Al,
        Bh,
        Bl,
        Ch,
        Cl,
        Dh,
        Dl,
        Eh,
        El,
        Fh,
        Fl,
        Gh,
        Gl,
        Hh,
        Hl
      } = this;
      for (let i = 0; i < 80; i++) {
        const sigma1h = rotrSH2(Eh, El, 14) ^ rotrSH2(Eh, El, 18) ^ rotrBH2(Eh, El, 41);
        const sigma1l = rotrSL2(Eh, El, 14) ^ rotrSL2(Eh, El, 18) ^ rotrBL2(Eh, El, 41);
        const CHIh = Eh & Fh ^ ~Eh & Gh;
        const CHIl = El & Fl ^ ~El & Gl;
        const T1ll = add5L2(Hl, sigma1l, CHIl, SHA512_Kl2[i], SHA512_W_L2[i]);
        const T1h = add5H2(T1ll, Hh, sigma1h, CHIh, SHA512_Kh2[i], SHA512_W_H2[i]);
        const T1l = T1ll | 0;
        const sigma0h = rotrSH2(Ah, Al, 28) ^ rotrBH2(Ah, Al, 34) ^ rotrBH2(Ah, Al, 39);
        const sigma0l = rotrSL2(Ah, Al, 28) ^ rotrBL2(Ah, Al, 34) ^ rotrBL2(Ah, Al, 39);
        const MAJh = Ah & Bh ^ Ah & Ch ^ Bh & Ch;
        const MAJl = Al & Bl ^ Al & Cl ^ Bl & Cl;
        Hh = Gh | 0;
        Hl = Gl | 0;
        Gh = Fh | 0;
        Gl = Fl | 0;
        Fh = Eh | 0;
        Fl = El | 0;
        ({
          h: Eh,
          l: El
        } = add2(Dh | 0, Dl | 0, T1h | 0, T1l | 0));
        Dh = Ch | 0;
        Dl = Cl | 0;
        Ch = Bh | 0;
        Cl = Bl | 0;
        Bh = Ah | 0;
        Bl = Al | 0;
        const All = add3L2(T1l, sigma0l, MAJl);
        Ah = add3H2(All, T1h, sigma0h, MAJh);
        Al = All | 0;
      }
      ({
        h: Ah,
        l: Al
      } = add2(this.Ah | 0, this.Al | 0, Ah | 0, Al | 0));
      ({
        h: Bh,
        l: Bl
      } = add2(this.Bh | 0, this.Bl | 0, Bh | 0, Bl | 0));
      ({
        h: Ch,
        l: Cl
      } = add2(this.Ch | 0, this.Cl | 0, Ch | 0, Cl | 0));
      ({
        h: Dh,
        l: Dl
      } = add2(this.Dh | 0, this.Dl | 0, Dh | 0, Dl | 0));
      ({
        h: Eh,
        l: El
      } = add2(this.Eh | 0, this.El | 0, Eh | 0, El | 0));
      ({
        h: Fh,
        l: Fl
      } = add2(this.Fh | 0, this.Fl | 0, Fh | 0, Fl | 0));
      ({
        h: Gh,
        l: Gl
      } = add2(this.Gh | 0, this.Gl | 0, Gh | 0, Gl | 0));
      ({
        h: Hh,
        l: Hl
      } = add2(this.Hh | 0, this.Hl | 0, Hh | 0, Hl | 0));
      this.set(Ah, Al, Bh, Bl, Ch, Cl, Dh, Dl, Eh, El, Fh, Fl, Gh, Gl, Hh, Hl);
    }
    roundClean() {
      clean2(SHA512_W_H2, SHA512_W_L2);
    }
    destroy() {
      this.destroyed = true;
      clean2(this.buffer);
      this.set(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }
  };
  var _SHA512 = class extends SHA2_64B {
    constructor() {
      super(64);
      __publicField(this, "Ah", SHA512_IV2[0] | 0);
      __publicField(this, "Al", SHA512_IV2[1] | 0);
      __publicField(this, "Bh", SHA512_IV2[2] | 0);
      __publicField(this, "Bl", SHA512_IV2[3] | 0);
      __publicField(this, "Ch", SHA512_IV2[4] | 0);
      __publicField(this, "Cl", SHA512_IV2[5] | 0);
      __publicField(this, "Dh", SHA512_IV2[6] | 0);
      __publicField(this, "Dl", SHA512_IV2[7] | 0);
      __publicField(this, "Eh", SHA512_IV2[8] | 0);
      __publicField(this, "El", SHA512_IV2[9] | 0);
      __publicField(this, "Fh", SHA512_IV2[10] | 0);
      __publicField(this, "Fl", SHA512_IV2[11] | 0);
      __publicField(this, "Gh", SHA512_IV2[12] | 0);
      __publicField(this, "Gl", SHA512_IV2[13] | 0);
      __publicField(this, "Hh", SHA512_IV2[14] | 0);
      __publicField(this, "Hl", SHA512_IV2[15] | 0);
    }
  };
  var sha5123 = /* @__PURE__ */createHasher2(() => new _SHA512(), /* @__PURE__ */oidNist(3));

  // ../../node_modules/@noble/curves/utils.js
  var abytes4 = (value, length, title) => abytes3(value, length, title);
  var anumber2 = anumber;
  var bytesToHex3 = bytesToHex2;
  var concatBytes3 = (...arrays) => concatBytes2(...arrays);
  var hexToBytes3 = hex3 => hexToBytes2(hex3);
  var isBytes4 = isBytes3;
  var randomBytes3 = bytesLength => randomBytes2(bytesLength);
  var _0n = /* @__PURE__ */BigInt(0);
  var _1n = /* @__PURE__ */BigInt(1);
  function abool(value, title = "") {
    if (typeof value !== "boolean") {
      const prefix = title && `"${title}" `;
      throw new TypeError(prefix + "expected boolean, got type=" + typeof value);
    }
    return value;
  }
  function abignumber(n) {
    if (typeof n === "bigint") {
      if (!isPosBig(n)) throw new RangeError("positive bigint expected, got " + n);
    } else anumber2(n);
    return n;
  }
  function asafenumber(value, title = "") {
    if (typeof value !== "number") {
      const prefix = title && `"${title}" `;
      throw new TypeError(prefix + "expected number, got type=" + typeof value);
    }
    if (!Number.isSafeInteger(value)) {
      const prefix = title && `"${title}" `;
      throw new RangeError(prefix + "expected safe integer, got " + value);
    }
  }
  function hexToNumber(hex3) {
    if (typeof hex3 !== "string") throw new TypeError("hex string expected, got " + typeof hex3);
    return hex3 === "" ? _0n : BigInt("0x" + hex3);
  }
  function bytesToNumberBE(bytes) {
    return hexToNumber(bytesToHex2(bytes));
  }
  function bytesToNumberLE(bytes) {
    return hexToNumber(bytesToHex2(copyBytes(abytes3(bytes)).reverse()));
  }
  function numberToBytesBE(n, len) {
    anumber(len);
    if (len === 0) throw new RangeError("zero length");
    n = abignumber(n);
    const hex3 = n.toString(16);
    if (hex3.length > len * 2) throw new RangeError("number too large");
    return hexToBytes2(hex3.padStart(len * 2, "0"));
  }
  function numberToBytesLE(n, len) {
    return numberToBytesBE(n, len).reverse();
  }
  function equalBytes(a, b) {
    a = abytes4(a);
    b = abytes4(b);
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff = diff | a[i] ^ b[i];
    return diff === 0;
  }
  function copyBytes(bytes) {
    return Uint8Array.from(abytes4(bytes));
  }
  function asciiToBytes(ascii) {
    if (typeof ascii !== "string") throw new TypeError("ascii string expected, got " + typeof ascii);
    return Uint8Array.from(ascii, (c, i) => {
      const charCode = c.charCodeAt(0);
      if (c.length !== 1 || charCode > 127) {
        throw new RangeError(`string contains non-ASCII character "${ascii[i]}" with code ${charCode} at position ${i}`);
      }
      return charCode;
    });
  }
  var isPosBig = n => typeof n === "bigint" && _0n <= n;
  function inRange(n, min, max) {
    return isPosBig(n) && isPosBig(min) && isPosBig(max) && min <= n && n < max;
  }
  function aInRange(title, n, min, max) {
    if (!inRange(n, min, max)) throw new RangeError("expected valid " + title + ": " + min + " <= n < " + max + ", got " + n);
  }
  function bitLen(n) {
    if (n < _0n) throw new Error("expected non-negative bigint, got " + n);
    let len;
    for (len = 0; n > _0n; n = n >> _1n, len += 1);
    return len;
  }
  var bitMask = n => (_1n << BigInt(n)) - _1n;
  function validateObject(object, fields = {}, optFields = {}) {
    if (Object.prototype.toString.call(object) !== "[object Object]") throw new TypeError("expected valid options object");
    function checkField(fieldName, expectedType, isOpt) {
      if (!isOpt && expectedType !== "function" && !Object.hasOwn(object, fieldName)) throw new TypeError(`param "${fieldName}" is invalid: expected own property`);
      const val = object[fieldName];
      if (isOpt && val === void 0) return;
      const current = typeof val;
      if (current !== expectedType || val === null) throw new TypeError(`param "${fieldName}" is invalid: expected ${expectedType}, got ${current}`);
    }
    const iter = (f, isOpt) => Object.entries(f).forEach(([k, v]) => checkField(k, v, isOpt));
    iter(fields, false);
    iter(optFields, true);
  }
  var notImplemented = () => {
    throw new Error("not implemented");
  };

  // ../../node_modules/@noble/curves/abstract/modular.js
  var _0n2 = /* @__PURE__ */BigInt(0);
  var _1n2 = /* @__PURE__ */BigInt(1);
  var _2n = /* @__PURE__ */BigInt(2);
  var _3n = /* @__PURE__ */BigInt(3);
  var _4n = /* @__PURE__ */BigInt(4);
  var _5n = /* @__PURE__ */BigInt(5);
  var _7n = /* @__PURE__ */BigInt(7);
  var _8n = /* @__PURE__ */BigInt(8);
  var _9n = /* @__PURE__ */BigInt(9);
  var _16n = /* @__PURE__ */BigInt(16);
  function mod(a, b) {
    if (b <= _0n2) throw new Error("mod: expected positive modulus, got " + b);
    const result = a % b;
    return result >= _0n2 ? result : b + result;
  }
  function pow22(x, power, modulo) {
    if (power < _0n2) throw new Error("pow2: expected non-negative exponent, got " + power);
    let res = x;
    while (power-- > _0n2) {
      res *= res;
      res %= modulo;
    }
    return res;
  }
  function invert2(number, modulo) {
    if (number === _0n2) throw new Error("invert: expected non-zero number");
    if (modulo <= _0n2) throw new Error("invert: expected positive modulus, got " + modulo);
    let a = mod(number, modulo);
    let b = modulo;
    let x = _0n2,
      y = _1n2,
      u = _1n2,
      v = _0n2;
    while (a !== _0n2) {
      const q = b / a;
      const r = b - a * q;
      const m = x - u * q;
      const n = y - v * q;
      b = a, a = r, x = u, y = v, u = m, v = n;
    }
    const gcd = b;
    if (gcd !== _1n2) throw new Error("invert: does not exist");
    return mod(x, modulo);
  }
  function assertIsSquare(Fp2, root, n) {
    const F2 = Fp2;
    if (!F2.eql(F2.sqr(root), n)) throw new Error("Cannot find square root");
  }
  function sqrt3mod4(Fp2, n) {
    const F2 = Fp2;
    const p1div4 = (F2.ORDER + _1n2) / _4n;
    const root = F2.pow(n, p1div4);
    assertIsSquare(F2, root, n);
    return root;
  }
  function sqrt5mod8(Fp2, n) {
    const F2 = Fp2;
    const p5div8 = (F2.ORDER - _5n) / _8n;
    const n2 = F2.mul(n, _2n);
    const v = F2.pow(n2, p5div8);
    const nv = F2.mul(n, v);
    const i = F2.mul(F2.mul(nv, _2n), v);
    const root = F2.mul(nv, F2.sub(i, F2.ONE));
    assertIsSquare(F2, root, n);
    return root;
  }
  function sqrt9mod16(P2) {
    const Fp_ = Field(P2);
    const tn = tonelliShanks(P2);
    const c1 = tn(Fp_, Fp_.neg(Fp_.ONE));
    const c2 = tn(Fp_, c1);
    const c3 = tn(Fp_, Fp_.neg(c1));
    const c4 = (P2 + _7n) / _16n;
    return (Fp2, n) => {
      const F2 = Fp2;
      let tv1 = F2.pow(n, c4);
      let tv2 = F2.mul(tv1, c1);
      const tv3 = F2.mul(tv1, c2);
      const tv4 = F2.mul(tv1, c3);
      const e1 = F2.eql(F2.sqr(tv2), n);
      const e2 = F2.eql(F2.sqr(tv3), n);
      tv1 = F2.cmov(tv1, tv2, e1);
      tv2 = F2.cmov(tv4, tv3, e2);
      const e3 = F2.eql(F2.sqr(tv2), n);
      const root = F2.cmov(tv1, tv2, e3);
      assertIsSquare(F2, root, n);
      return root;
    };
  }
  function tonelliShanks(P2) {
    if (P2 < _3n) throw new Error("sqrt is not defined for small field");
    let Q2 = P2 - _1n2;
    let S = 0;
    while (Q2 % _2n === _0n2) {
      Q2 /= _2n;
      S++;
    }
    let Z = _2n;
    const _Fp = Field(P2);
    while (FpLegendre(_Fp, Z) === 1) {
      if (Z++ > 1e3) throw new Error("Cannot find square root: probably non-prime P");
    }
    if (S === 1) return sqrt3mod4;
    let cc = _Fp.pow(Z, Q2);
    const Q1div2 = (Q2 + _1n2) / _2n;
    return function tonelliSlow(Fp2, n) {
      const F2 = Fp2;
      if (F2.is0(n)) return n;
      if (FpLegendre(F2, n) !== 1) throw new Error("Cannot find square root");
      let M2 = S;
      let c = F2.mul(F2.ONE, cc);
      let t = F2.pow(n, Q2);
      let R2 = F2.pow(n, Q1div2);
      while (!F2.eql(t, F2.ONE)) {
        if (F2.is0(t)) return F2.ZERO;
        let i = 1;
        let t_tmp = F2.sqr(t);
        while (!F2.eql(t_tmp, F2.ONE)) {
          i++;
          t_tmp = F2.sqr(t_tmp);
          if (i === M2) throw new Error("Cannot find square root");
        }
        const exponent = _1n2 << BigInt(M2 - i - 1);
        const b = F2.pow(c, exponent);
        M2 = i;
        c = F2.sqr(b);
        t = F2.mul(t, c);
        R2 = F2.mul(R2, b);
      }
      return R2;
    };
  }
  function FpSqrt(P2) {
    if (P2 % _4n === _3n) return sqrt3mod4;
    if (P2 % _8n === _5n) return sqrt5mod8;
    if (P2 % _16n === _9n) return sqrt9mod16(P2);
    return tonelliShanks(P2);
  }
  var isNegativeLE = (num, modulo) => (mod(num, modulo) & _1n2) === _1n2;
  var FIELD_FIELDS = ["create", "isValid", "is0", "neg", "inv", "sqrt", "sqr", "eql", "add", "sub", "mul", "pow", "div", "addN", "subN", "mulN", "sqrN"];
  function validateField(field) {
    const initial = {
      ORDER: "bigint",
      BYTES: "number",
      BITS: "number"
    };
    const opts = FIELD_FIELDS.reduce((map, val) => {
      map[val] = "function";
      return map;
    }, initial);
    validateObject(field, opts);
    asafenumber(field.BYTES, "BYTES");
    asafenumber(field.BITS, "BITS");
    if (field.BYTES < 1 || field.BITS < 1) throw new Error("invalid field: expected BYTES/BITS > 0");
    if (field.ORDER <= _1n2) throw new Error("invalid field: expected ORDER > 1, got " + field.ORDER);
    return field;
  }
  function FpPow(Fp2, num, power) {
    const F2 = Fp2;
    if (power < _0n2) throw new Error("invalid exponent, negatives unsupported");
    if (power === _0n2) return F2.ONE;
    if (power === _1n2) return num;
    let p = F2.ONE;
    let d = num;
    while (power > _0n2) {
      if (power & _1n2) p = F2.mul(p, d);
      d = F2.sqr(d);
      power = power >> _1n2;
    }
    return p;
  }
  function FpInvertBatch(Fp2, nums, passZero = false) {
    const F2 = Fp2;
    const inverted = new Array(nums.length).fill(passZero ? F2.ZERO : void 0);
    const multipliedAcc = nums.reduce((acc2, num, i) => {
      if (F2.is0(num)) return acc2;
      inverted[i] = acc2;
      return F2.mul(acc2, num);
    }, F2.ONE);
    const invertedAcc = F2.inv(multipliedAcc);
    nums.reduceRight((acc2, num, i) => {
      if (F2.is0(num)) return acc2;
      inverted[i] = F2.mul(acc2, inverted[i]);
      return F2.mul(acc2, num);
    }, invertedAcc);
    return inverted;
  }
  function FpLegendre(Fp2, n) {
    const F2 = Fp2;
    const p1mod2 = (F2.ORDER - _1n2) / _2n;
    const powered = F2.pow(n, p1mod2);
    const yes = F2.eql(powered, F2.ONE);
    const zero = F2.eql(powered, F2.ZERO);
    const no = F2.eql(powered, F2.neg(F2.ONE));
    if (!yes && !zero && !no) throw new Error("invalid Legendre symbol result");
    return yes ? 1 : zero ? 0 : -1;
  }
  function nLength(n, nBitLength) {
    if (nBitLength !== void 0) anumber2(nBitLength);
    if (n <= _0n2) throw new Error("invalid n length: expected positive n, got " + n);
    if (nBitLength !== void 0 && nBitLength < 1) throw new Error("invalid n length: expected positive bit length, got " + nBitLength);
    const bits = bitLen(n);
    if (nBitLength !== void 0 && nBitLength < bits) throw new Error(`invalid n length: expected bit length (${bits}) >= n.length (${nBitLength})`);
    const _nBitLength = nBitLength !== void 0 ? nBitLength : bits;
    const nByteLength = Math.ceil(_nBitLength / 8);
    return {
      nBitLength: _nBitLength,
      nByteLength
    };
  }
  var FIELD_SQRT = /* @__PURE__ */new WeakMap();
  var _Field = class {
    constructor(ORDER, opts = {}) {
      __publicField(this, "ORDER");
      __publicField(this, "BITS");
      __publicField(this, "BYTES");
      __publicField(this, "isLE");
      __publicField(this, "ZERO", _0n2);
      __publicField(this, "ONE", _1n2);
      __publicField(this, "_lengths");
      __publicField(this, "_mod");
      if (ORDER <= _1n2) throw new Error("invalid field: expected ORDER > 1, got " + ORDER);
      let _nbitLength = void 0;
      this.isLE = false;
      if (opts != null && typeof opts === "object") {
        if (typeof opts.BITS === "number") _nbitLength = opts.BITS;
        if (typeof opts.sqrt === "function") Object.defineProperty(this, "sqrt", {
          value: opts.sqrt,
          enumerable: true
        });
        if (typeof opts.isLE === "boolean") this.isLE = opts.isLE;
        if (opts.allowedLengths) this._lengths = Object.freeze(opts.allowedLengths.slice());
        if (typeof opts.modFromBytes === "boolean") this._mod = opts.modFromBytes;
      }
      const {
        nBitLength,
        nByteLength
      } = nLength(ORDER, _nbitLength);
      if (nByteLength > 2048) throw new Error("invalid field: expected ORDER of <= 2048 bytes");
      this.ORDER = ORDER;
      this.BITS = nBitLength;
      this.BYTES = nByteLength;
      Object.freeze(this);
    }
    create(num) {
      return mod(num, this.ORDER);
    }
    isValid(num) {
      if (typeof num !== "bigint") throw new TypeError("invalid field element: expected bigint, got " + typeof num);
      return _0n2 <= num && num < this.ORDER;
    }
    is0(num) {
      return num === _0n2;
    }
    // is valid and invertible
    isValidNot0(num) {
      return !this.is0(num) && this.isValid(num);
    }
    isOdd(num) {
      return (num & _1n2) === _1n2;
    }
    neg(num) {
      return mod(-num, this.ORDER);
    }
    eql(lhs, rhs) {
      return lhs === rhs;
    }
    sqr(num) {
      return mod(num * num, this.ORDER);
    }
    add(lhs, rhs) {
      return mod(lhs + rhs, this.ORDER);
    }
    sub(lhs, rhs) {
      return mod(lhs - rhs, this.ORDER);
    }
    mul(lhs, rhs) {
      return mod(lhs * rhs, this.ORDER);
    }
    pow(num, power) {
      return FpPow(this, num, power);
    }
    div(lhs, rhs) {
      return mod(lhs * invert2(rhs, this.ORDER), this.ORDER);
    }
    // Same as above, but doesn't normalize
    sqrN(num) {
      return num * num;
    }
    addN(lhs, rhs) {
      return lhs + rhs;
    }
    subN(lhs, rhs) {
      return lhs - rhs;
    }
    mulN(lhs, rhs) {
      return lhs * rhs;
    }
    inv(num) {
      return invert2(num, this.ORDER);
    }
    sqrt(num) {
      let sqrt = FIELD_SQRT.get(this);
      if (!sqrt) FIELD_SQRT.set(this, sqrt = FpSqrt(this.ORDER));
      return sqrt(this, num);
    }
    toBytes(num) {
      return this.isLE ? numberToBytesLE(num, this.BYTES) : numberToBytesBE(num, this.BYTES);
    }
    fromBytes(bytes, skipValidation = false) {
      abytes4(bytes);
      const {
        _lengths: allowedLengths,
        BYTES,
        isLE: isLE2,
        ORDER,
        _mod: modFromBytes
      } = this;
      if (allowedLengths) {
        if (bytes.length < 1 || !allowedLengths.includes(bytes.length) || bytes.length > BYTES) {
          throw new Error("Field.fromBytes: expected " + allowedLengths + " bytes, got " + bytes.length);
        }
        const padded = new Uint8Array(BYTES);
        padded.set(bytes, isLE2 ? 0 : padded.length - bytes.length);
        bytes = padded;
      }
      if (bytes.length !== BYTES) throw new Error("Field.fromBytes: expected " + BYTES + " bytes, got " + bytes.length);
      let scalar = isLE2 ? bytesToNumberLE(bytes) : bytesToNumberBE(bytes);
      if (modFromBytes) scalar = mod(scalar, ORDER);
      if (!skipValidation) {
        if (!this.isValid(scalar)) throw new Error("invalid field element: outside of range 0..ORDER");
      }
      return scalar;
    }
    // TODO: we don't need it here, move out to separate fn
    invertBatch(lst) {
      return FpInvertBatch(this, lst);
    }
    // We can't move this out because Fp6, Fp12 implement it
    // and it's unclear what to return in there.
    cmov(a, b, condition) {
      abool(condition, "condition");
      return condition ? b : a;
    }
  };
  Object.freeze(_Field.prototype);
  function Field(ORDER, opts = {}) {
    return new _Field(ORDER, opts);
  }

  // ../../node_modules/@noble/curves/abstract/curve.js
  var _0n3 = /* @__PURE__ */BigInt(0);
  var _1n3 = /* @__PURE__ */BigInt(1);
  function negateCt(condition, item) {
    const neg = item.negate();
    return condition ? neg : item;
  }
  function normalizeZ(c, points) {
    const invertedZs = FpInvertBatch(c.Fp, points.map(p => p.Z));
    return points.map((p, i) => c.fromAffine(p.toAffine(invertedZs[i])));
  }
  function validateW(W2, bits) {
    if (!Number.isSafeInteger(W2) || W2 <= 0 || W2 > bits) throw new Error("invalid window size, expected [1.." + bits + "], got W=" + W2);
  }
  function calcWOpts(W2, scalarBits2) {
    validateW(W2, scalarBits2);
    const windows = Math.ceil(scalarBits2 / W2) + 1;
    const windowSize = 2 ** (W2 - 1);
    const maxNumber = 2 ** W2;
    const mask = bitMask(W2);
    const shiftBy = BigInt(W2);
    return {
      windows,
      windowSize,
      mask,
      maxNumber,
      shiftBy
    };
  }
  function calcOffsets(n, window, wOpts) {
    const {
      windowSize,
      mask,
      maxNumber,
      shiftBy
    } = wOpts;
    let wbits = Number(n & mask);
    let nextN = n >> shiftBy;
    if (wbits > windowSize) {
      wbits -= maxNumber;
      nextN += _1n3;
    }
    const offsetStart = window * windowSize;
    const offset = offsetStart + Math.abs(wbits) - 1;
    const isZero = wbits === 0;
    const isNeg = wbits < 0;
    const isNegF = window % 2 !== 0;
    const offsetF = offsetStart;
    return {
      nextN,
      offset,
      isZero,
      isNeg,
      isNegF,
      offsetF
    };
  }
  var pointPrecomputes = /* @__PURE__ */new WeakMap();
  var pointWindowSizes = /* @__PURE__ */new WeakMap();
  function getW(P2) {
    return pointWindowSizes.get(P2) || 1;
  }
  function assert0(n) {
    if (n !== _0n3) throw new Error("invalid wNAF");
  }
  var wNAF2 = class {
    // Parametrized with a given Point class (not individual point)
    constructor(Point2, bits) {
      __publicField(this, "BASE");
      __publicField(this, "ZERO");
      __publicField(this, "Fn");
      __publicField(this, "bits");
      this.BASE = Point2.BASE;
      this.ZERO = Point2.ZERO;
      this.Fn = Point2.Fn;
      this.bits = bits;
    }
    // non-const time multiplication ladder
    _unsafeLadder(elm, n, p = this.ZERO) {
      let d = elm;
      while (n > _0n3) {
        if (n & _1n3) p = p.add(d);
        d = d.double();
        n = n >> _1n3;
      }
      return p;
    }
    /**
     * Creates a wNAF precomputation window. Used for caching.
     * Default window size is set by `utils.precompute()` and is equal to 8.
     * Number of precomputed points depends on the curve size:
     * 2^(𝑊−1) * (Math.ceil(𝑛 / 𝑊) + 1), where:
     * - 𝑊 is the window size
     * - 𝑛 is the bitlength of the curve order.
     * For a 256-bit curve and window size 8, the number of precomputed points is 128 * 33 = 4224.
     * @param point - Point instance
     * @param W - window size
     * @returns precomputed point tables flattened to a single array
     */
    precomputeWindow(point, W2) {
      const {
        windows,
        windowSize
      } = calcWOpts(W2, this.bits);
      const points = [];
      let p = point;
      let base = p;
      for (let window = 0; window < windows; window++) {
        base = p;
        points.push(base);
        for (let i = 1; i < windowSize; i++) {
          base = base.add(p);
          points.push(base);
        }
        p = base.double();
      }
      return points;
    }
    /**
     * Implements ec multiplication using precomputed tables and w-ary non-adjacent form.
     * More compact implementation:
     * https://github.com/paulmillr/noble-secp256k1/blob/47cb1669b6e506ad66b35fe7d76132ae97465da2/index.ts#L502-L541
     * @returns real and fake (for const-time) points
     */
    wNAF(W2, precomputes, n) {
      if (!this.Fn.isValid(n)) throw new Error("invalid scalar");
      let p = this.ZERO;
      let f = this.BASE;
      const wo = calcWOpts(W2, this.bits);
      for (let window = 0; window < wo.windows; window++) {
        const {
          nextN,
          offset,
          isZero,
          isNeg,
          isNegF,
          offsetF
        } = calcOffsets(n, window, wo);
        n = nextN;
        if (isZero) {
          f = f.add(negateCt(isNegF, precomputes[offsetF]));
        } else {
          p = p.add(negateCt(isNeg, precomputes[offset]));
        }
      }
      assert0(n);
      return {
        p,
        f
      };
    }
    /**
     * Implements unsafe EC multiplication using precomputed tables
     * and w-ary non-adjacent form.
     * @param acc - accumulator point to add result of multiplication
     * @returns point
     */
    wNAFUnsafe(W2, precomputes, n, acc2 = this.ZERO) {
      const wo = calcWOpts(W2, this.bits);
      for (let window = 0; window < wo.windows; window++) {
        if (n === _0n3) break;
        const {
          nextN,
          offset,
          isZero,
          isNeg
        } = calcOffsets(n, window, wo);
        n = nextN;
        if (isZero) {
          continue;
        } else {
          const item = precomputes[offset];
          acc2 = acc2.add(isNeg ? item.negate() : item);
        }
      }
      assert0(n);
      return acc2;
    }
    getPrecomputes(W2, point, transform) {
      let comp = pointPrecomputes.get(point);
      if (!comp) {
        comp = this.precomputeWindow(point, W2);
        if (W2 !== 1) {
          if (typeof transform === "function") comp = transform(comp);
          pointPrecomputes.set(point, comp);
        }
      }
      return comp;
    }
    cached(point, scalar, transform) {
      const W2 = getW(point);
      return this.wNAF(W2, this.getPrecomputes(W2, point, transform), scalar);
    }
    unsafe(point, scalar, transform, prev) {
      const W2 = getW(point);
      if (W2 === 1) return this._unsafeLadder(point, scalar, prev);
      return this.wNAFUnsafe(W2, this.getPrecomputes(W2, point, transform), scalar, prev);
    }
    // We calculate precomputes for elliptic curve point multiplication
    // using windowed method. This specifies window size and
    // stores precomputed values. Usually only base point would be precomputed.
    createCache(P2, W2) {
      validateW(W2, this.bits);
      pointWindowSizes.set(P2, W2);
      pointPrecomputes.delete(P2);
    }
    hasCache(elm) {
      return getW(elm) !== 1;
    }
  };
  function createField(order, field, isLE2) {
    if (field) {
      if (field.ORDER !== order) throw new Error("Field.ORDER must match order: Fp == p, Fn == n");
      validateField(field);
      return field;
    } else {
      return Field(order, {
        isLE: isLE2
      });
    }
  }
  function createCurveFields(type, CURVE, curveOpts = {}, FpFnLE) {
    if (FpFnLE === void 0) FpFnLE = type === "edwards";
    if (!CURVE || typeof CURVE !== "object") throw new Error(`expected valid ${type} CURVE object`);
    for (const p of ["p", "n", "h"]) {
      const val = CURVE[p];
      if (!(typeof val === "bigint" && val > _0n3)) throw new Error(`CURVE.${p} must be positive bigint`);
    }
    const Fp2 = createField(CURVE.p, curveOpts.Fp, FpFnLE);
    const Fn2 = createField(CURVE.n, curveOpts.Fn, FpFnLE);
    const _b = type === "weierstrass" ? "b" : "d";
    const params = ["Gx", "Gy", "a", _b];
    for (const p of params) {
      if (!Fp2.isValid(CURVE[p])) throw new Error(`CURVE.${p} must be valid field element of CURVE.Fp`);
    }
    CURVE = Object.freeze(Object.assign({}, CURVE));
    return {
      CURVE,
      Fp: Fp2,
      Fn: Fn2
    };
  }
  function createKeygen(randomSecretKey, getPublicKey2) {
    return function keygen(seed) {
      const secretKey = randomSecretKey(seed);
      return {
        secretKey,
        publicKey: getPublicKey2(secretKey)
      };
    };
  }

  // ../../node_modules/@noble/curves/abstract/edwards.js
  var _0n4 = /* @__PURE__ */BigInt(0);
  var _1n4 = /* @__PURE__ */BigInt(1);
  var _2n2 = /* @__PURE__ */BigInt(2);
  var _8n2 = /* @__PURE__ */BigInt(8);
  function isEdValidXY(Fp2, CURVE, x, y) {
    const x2 = Fp2.sqr(x);
    const y2 = Fp2.sqr(y);
    const left = Fp2.add(Fp2.mul(CURVE.a, x2), y2);
    const right = Fp2.add(Fp2.ONE, Fp2.mul(CURVE.d, Fp2.mul(x2, y2)));
    return Fp2.eql(left, right);
  }
  function edwards(params, extraOpts = {}) {
    const opts = extraOpts;
    const validated = createCurveFields("edwards", params, opts, opts.FpFnLE);
    const {
      Fp: Fp2,
      Fn: Fn2
    } = validated;
    let CURVE = validated.CURVE;
    const {
      h: cofactor
    } = CURVE;
    validateObject(opts, {}, {
      uvRatio: "function"
    });
    const MASK = _2n2 << BigInt(Fn2.BYTES * 8) - _1n4;
    const modP = n => Fp2.create(n);
    const uvRatio3 = opts.uvRatio === void 0 ? (u, v) => {
      try {
        return {
          isValid: true,
          value: Fp2.sqrt(Fp2.div(u, v))
        };
      } catch (e) {
        return {
          isValid: false,
          value: _0n4
        };
      }
    } : opts.uvRatio;
    if (!isEdValidXY(Fp2, CURVE, CURVE.Gx, CURVE.Gy)) throw new Error("bad curve params: generator point");
    function acoord(title, n, banZero = false) {
      const min = banZero ? _1n4 : _0n4;
      aInRange("coordinate " + title, n, min, MASK);
      return n;
    }
    function aedpoint(other) {
      if (!(other instanceof Point2)) throw new Error("EdwardsPoint expected");
    }
    const _Point2 = class _Point2 {
      constructor(X, Y, Z, T2) {
        __publicField(this, "X");
        __publicField(this, "Y");
        __publicField(this, "Z");
        __publicField(this, "T");
        this.X = acoord("x", X);
        this.Y = acoord("y", Y);
        this.Z = acoord("z", Z, true);
        this.T = acoord("t", T2);
        Object.freeze(this);
      }
      static CURVE() {
        return CURVE;
      }
      /**
       * Create one extended Edwards point from affine coordinates.
       * Does NOT validate that the point is on-curve or torsion-free.
       * Use `.assertValidity()` on adversarial inputs.
       */
      static fromAffine(p) {
        if (p instanceof _Point2) throw new Error("extended point not allowed");
        const {
          x,
          y
        } = p || {};
        acoord("x", x);
        acoord("y", y);
        return new _Point2(x, y, _1n4, modP(x * y));
      }
      // Uses algo from RFC8032 5.1.3.
      static fromBytes(bytes, zip215 = false) {
        const len = Fp2.BYTES;
        const {
          a,
          d
        } = CURVE;
        bytes = copyBytes(abytes4(bytes, len, "point"));
        abool(zip215, "zip215");
        const normed = copyBytes(bytes);
        const lastByte = bytes[len - 1];
        normed[len - 1] = lastByte & ~128;
        const y = bytesToNumberLE(normed);
        const max = zip215 ? MASK : Fp2.ORDER;
        aInRange("point.y", y, _0n4, max);
        const y2 = modP(y * y);
        const u = modP(y2 - _1n4);
        const v = modP(d * y2 - a);
        let {
          isValid,
          value: x
        } = uvRatio3(u, v);
        if (!isValid) throw new Error("bad point: invalid y coordinate");
        const isXOdd = (x & _1n4) === _1n4;
        const isLastByteOdd = (lastByte & 128) !== 0;
        if (!zip215 && x === _0n4 && isLastByteOdd) throw new Error("bad point: x=0 and x_0=1");
        if (isLastByteOdd !== isXOdd) x = modP(-x);
        return _Point2.fromAffine({
          x,
          y
        });
      }
      static fromHex(hex3, zip215 = false) {
        return _Point2.fromBytes(hexToBytes3(hex3), zip215);
      }
      get x() {
        return this.toAffine().x;
      }
      get y() {
        return this.toAffine().y;
      }
      precompute(windowSize = 8, isLazy = true) {
        wnaf.createCache(this, windowSize);
        if (!isLazy) this.multiply(_2n2);
        return this;
      }
      // Useful in fromAffine() - not for fromBytes(), which always created valid points.
      assertValidity() {
        const p = this;
        const {
          a,
          d
        } = CURVE;
        if (p.is0()) throw new Error("bad point: ZERO");
        const {
          X,
          Y,
          Z,
          T: T2
        } = p;
        const X2 = modP(X * X);
        const Y2 = modP(Y * Y);
        const Z2 = modP(Z * Z);
        const Z4 = modP(Z2 * Z2);
        const aX2 = modP(X2 * a);
        const left = modP(Z2 * modP(aX2 + Y2));
        const right = modP(Z4 + modP(d * modP(X2 * Y2)));
        if (left !== right) throw new Error("bad point: equation left != right (1)");
        const XY = modP(X * Y);
        const ZT = modP(Z * T2);
        if (XY !== ZT) throw new Error("bad point: equation left != right (2)");
      }
      // Compare one point to another.
      equals(other) {
        aedpoint(other);
        const {
          X: X1,
          Y: Y1,
          Z: Z1
        } = this;
        const {
          X: X2,
          Y: Y2,
          Z: Z2
        } = other;
        const X1Z2 = modP(X1 * Z2);
        const X2Z1 = modP(X2 * Z1);
        const Y1Z2 = modP(Y1 * Z2);
        const Y2Z1 = modP(Y2 * Z1);
        return X1Z2 === X2Z1 && Y1Z2 === Y2Z1;
      }
      is0() {
        return this.equals(_Point2.ZERO);
      }
      negate() {
        return new _Point2(modP(-this.X), this.Y, this.Z, modP(-this.T));
      }
      // Fast algo for doubling Extended Point.
      // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#doubling-dbl-2008-hwcd
      // Cost: 4M + 4S + 1*a + 6add + 1*2.
      double() {
        const {
          a
        } = CURVE;
        const {
          X: X1,
          Y: Y1,
          Z: Z1
        } = this;
        const A = modP(X1 * X1);
        const B2 = modP(Y1 * Y1);
        const C2 = modP(_2n2 * modP(Z1 * Z1));
        const D3 = modP(a * A);
        const x1y1 = X1 + Y1;
        const E = modP(modP(x1y1 * x1y1) - A - B2);
        const G2 = D3 + B2;
        const F2 = G2 - C2;
        const H = D3 - B2;
        const X3 = modP(E * F2);
        const Y3 = modP(G2 * H);
        const T3 = modP(E * H);
        const Z3 = modP(F2 * G2);
        return new _Point2(X3, Y3, Z3, T3);
      }
      // Fast algo for adding 2 Extended Points.
      // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#addition-add-2008-hwcd
      // Cost: 9M + 1*a + 1*d + 7add.
      add(other) {
        aedpoint(other);
        const {
          a,
          d
        } = CURVE;
        const {
          X: X1,
          Y: Y1,
          Z: Z1,
          T: T1
        } = this;
        const {
          X: X2,
          Y: Y2,
          Z: Z2,
          T: T2
        } = other;
        const A = modP(X1 * X2);
        const B2 = modP(Y1 * Y2);
        const C2 = modP(T1 * d * T2);
        const D3 = modP(Z1 * Z2);
        const E = modP((X1 + Y1) * (X2 + Y2) - A - B2);
        const F2 = D3 - C2;
        const G2 = D3 + C2;
        const H = modP(B2 - a * A);
        const X3 = modP(E * F2);
        const Y3 = modP(G2 * H);
        const T3 = modP(E * H);
        const Z3 = modP(F2 * G2);
        return new _Point2(X3, Y3, Z3, T3);
      }
      subtract(other) {
        aedpoint(other);
        return this.add(other.negate());
      }
      // Constant-time multiplication.
      multiply(scalar) {
        if (!Fn2.isValidNot0(scalar)) throw new RangeError("invalid scalar: expected 1 <= sc < curve.n");
        const {
          p,
          f
        } = wnaf.cached(this, scalar, p2 => normalizeZ(_Point2, p2));
        return normalizeZ(_Point2, [p, f])[0];
      }
      // Non-constant-time multiplication. Uses double-and-add algorithm.
      // It's faster, but should only be used when you don't care about
      // an exposed private key e.g. sig verification.
      // Keeps the same subgroup-scalar contract: 0 is allowed for public-scalar callers, but
      // n and larger values are rejected instead of being reduced mod n to the identity point.
      multiplyUnsafe(scalar) {
        if (!Fn2.isValid(scalar)) throw new RangeError("invalid scalar: expected 0 <= sc < curve.n");
        if (scalar === _0n4) return _Point2.ZERO;
        if (this.is0() || scalar === _1n4) return this;
        return wnaf.unsafe(this, scalar, p => normalizeZ(_Point2, p));
      }
      // Checks if point is of small order.
      // If you add something to small order point, you will have "dirty"
      // point with torsion component.
      // Clears cofactor and checks if the result is 0.
      isSmallOrder() {
        return this.clearCofactor().is0();
      }
      // Multiplies point by curve order and checks if the result is 0.
      // Returns `false` is the point is dirty.
      isTorsionFree() {
        return wnaf.unsafe(this, CURVE.n).is0();
      }
      // Converts Extended point to default (x, y) coordinates.
      // Can accept precomputed Z^-1 - for example, from invertBatch.
      toAffine(invertedZ) {
        const p = this;
        let iz = invertedZ;
        const {
          X,
          Y,
          Z
        } = p;
        const is0 = p.is0();
        if (iz == null) iz = is0 ? _8n2 : Fp2.inv(Z);
        const x = modP(X * iz);
        const y = modP(Y * iz);
        const zz = Fp2.mul(Z, iz);
        if (is0) return {
          x: _0n4,
          y: _1n4
        };
        if (zz !== _1n4) throw new Error("invZ was invalid");
        return {
          x,
          y
        };
      }
      clearCofactor() {
        if (cofactor === _1n4) return this;
        return this.multiplyUnsafe(cofactor);
      }
      toBytes() {
        var _c;
        const {
          x,
          y
        } = this.toAffine();
        const bytes = Fp2.toBytes(y);
        bytes[_c = bytes.length - 1] = bytes[_c] | (x & _1n4 ? 128 : 0);
        return bytes;
      }
      toHex() {
        return bytesToHex3(this.toBytes());
      }
      toString() {
        return `<Point ${this.is0() ? "ZERO" : this.toHex()}>`;
      }
    };
    // base / generator point
    __publicField(_Point2, "BASE", new _Point2(CURVE.Gx, CURVE.Gy, _1n4, modP(CURVE.Gx * CURVE.Gy)));
    // zero / infinity / identity point
    __publicField(_Point2, "ZERO", new _Point2(_0n4, _1n4, _1n4, _0n4));
    // 0, 1, 1, 0
    // math field
    __publicField(_Point2, "Fp", Fp2);
    // scalar field
    __publicField(_Point2, "Fn", Fn2);
    let Point2 = _Point2;
    const wnaf = new wNAF2(Point2, Fn2.BITS);
    if (Fn2.BITS >= 8) Point2.BASE.precompute(8);
    Object.freeze(Point2.prototype);
    Object.freeze(Point2);
    return Point2;
  }
  var PrimeEdwardsPoint = class {
    /**
     * Wrap one internal Edwards representative directly.
     * This is not a canonical encoding boundary: alternate Edwards
     * representatives may still describe the same abstract wrapper element.
     */
    constructor(ep) {
      __publicField(this, "ep");
      this.ep = ep;
    }
    // Static methods that must be implemented by subclasses
    static fromBytes(_bytes) {
      notImplemented();
    }
    static fromHex(_hex) {
      notImplemented();
    }
    get x() {
      return this.toAffine().x;
    }
    get y() {
      return this.toAffine().y;
    }
    // Common implementations
    clearCofactor() {
      return this;
    }
    assertValidity() {
      this.ep.assertValidity();
    }
    /**
     * Return affine coordinates of the current internal Edwards representative.
     * This is a convenience helper, not a canonical Ristretto/Decaf encoding.
     * Equal abstract elements may expose different `x` / `y`; use
     * `toBytes()` / `fromBytes()` for canonical roundtrips.
     */
    toAffine(invertedZ) {
      return this.ep.toAffine(invertedZ);
    }
    toHex() {
      return bytesToHex3(this.toBytes());
    }
    toString() {
      return this.toHex();
    }
    isTorsionFree() {
      return true;
    }
    isSmallOrder() {
      return false;
    }
    add(other) {
      this.assertSame(other);
      return this.init(this.ep.add(other.ep));
    }
    subtract(other) {
      this.assertSame(other);
      return this.init(this.ep.subtract(other.ep));
    }
    multiply(scalar) {
      return this.init(this.ep.multiply(scalar));
    }
    multiplyUnsafe(scalar) {
      return this.init(this.ep.multiplyUnsafe(scalar));
    }
    double() {
      return this.init(this.ep.double());
    }
    negate() {
      return this.init(this.ep.negate());
    }
    precompute(windowSize, isLazy) {
      this.ep.precompute(windowSize, isLazy);
      return this;
    }
  };
  __publicField(PrimeEdwardsPoint, "BASE");
  __publicField(PrimeEdwardsPoint, "ZERO");
  __publicField(PrimeEdwardsPoint, "Fp");
  __publicField(PrimeEdwardsPoint, "Fn");
  function eddsa(Point2, cHash, eddsaOpts = {}) {
    if (typeof cHash !== "function") throw new Error('"hash" function param is required');
    const hash = cHash;
    const opts = eddsaOpts;
    validateObject(opts, {}, {
      adjustScalarBytes: "function",
      randomBytes: "function",
      domain: "function",
      prehash: "function",
      zip215: "boolean",
      mapToCurve: "function"
    });
    const {
      prehash
    } = opts;
    const {
      BASE,
      Fp: Fp2,
      Fn: Fn2
    } = Point2;
    const outputLen = hash.outputLen;
    const expectedLen = 2 * Fp2.BYTES;
    if (outputLen !== void 0) {
      asafenumber(outputLen, "hash.outputLen");
      if (outputLen !== expectedLen) throw new Error(`hash.outputLen must be ${expectedLen}, got ${outputLen}`);
    }
    const randomBytes6 = opts.randomBytes === void 0 ? randomBytes3 : opts.randomBytes;
    const adjustScalarBytes2 = opts.adjustScalarBytes === void 0 ? bytes => bytes : opts.adjustScalarBytes;
    const domain2 = opts.domain === void 0 ? (data, ctx, phflag) => {
      abool(phflag, "phflag");
      if (ctx.length || phflag) throw new Error("Contexts/pre-hash are not supported");
      return data;
    } : opts.domain;
    function modN_LE(hash2) {
      return Fn2.create(bytesToNumberLE(hash2));
    }
    function getPrivateScalar(key) {
      const len = lengths.secretKey;
      abytes4(key, lengths.secretKey, "secretKey");
      const hashed = abytes4(hash(key), 2 * len, "hashedSecretKey");
      const head = adjustScalarBytes2(hashed.slice(0, len));
      const prefix = hashed.slice(len, 2 * len);
      const scalar = modN_LE(head);
      return {
        head,
        prefix,
        scalar
      };
    }
    function getExtendedPublicKey2(secretKey) {
      const {
        head,
        prefix,
        scalar
      } = getPrivateScalar(secretKey);
      const point = BASE.multiply(scalar);
      const pointBytes = point.toBytes();
      return {
        head,
        prefix,
        scalar,
        point,
        pointBytes
      };
    }
    function getPublicKey2(secretKey) {
      return getExtendedPublicKey2(secretKey).pointBytes;
    }
    function hashDomainToScalar(context = Uint8Array.of(), ...msgs) {
      const msg = concatBytes3(...msgs);
      return modN_LE(hash(domain2(msg, abytes4(context, void 0, "context"), !!prehash)));
    }
    function sign3(msg, secretKey, options = {}) {
      msg = abytes4(msg, void 0, "message");
      if (prehash) msg = prehash(msg);
      const {
        prefix,
        scalar,
        pointBytes
      } = getExtendedPublicKey2(secretKey);
      const r = hashDomainToScalar(options.context, prefix, msg);
      const R2 = BASE.multiply(r).toBytes();
      const k = hashDomainToScalar(options.context, R2, pointBytes, msg);
      const s = Fn2.create(r + k * scalar);
      if (!Fn2.isValid(s)) throw new Error("sign failed: invalid s");
      const rs = concatBytes3(R2, Fn2.toBytes(s));
      return abytes4(rs, lengths.signature, "result");
    }
    const verifyOpts = {
      zip215: opts.zip215
    };
    function verify3(sig, msg, publicKey, options = verifyOpts) {
      const {
        context
      } = options;
      const zip215 = options.zip215 === void 0 ? !!verifyOpts.zip215 : options.zip215;
      const len = lengths.signature;
      sig = abytes4(sig, len, "signature");
      msg = abytes4(msg, void 0, "message");
      publicKey = abytes4(publicKey, lengths.publicKey, "publicKey");
      if (zip215 !== void 0) abool(zip215, "zip215");
      if (prehash) msg = prehash(msg);
      const mid = len / 2;
      const r = sig.subarray(0, mid);
      const s = bytesToNumberLE(sig.subarray(mid, len));
      let A, R2, SB;
      try {
        A = Point2.fromBytes(publicKey, zip215);
        R2 = Point2.fromBytes(r, zip215);
        SB = BASE.multiplyUnsafe(s);
      } catch (error) {
        return false;
      }
      if (!zip215 && A.isSmallOrder()) return false;
      const k = hashDomainToScalar(context, r, publicKey, msg);
      const RkA = R2.add(A.multiplyUnsafe(k));
      return RkA.subtract(SB).clearCofactor().is0();
    }
    const _size = Fp2.BYTES;
    const lengths = {
      secretKey: _size,
      publicKey: _size,
      signature: 2 * _size,
      seed: _size
    };
    function randomSecretKey(seed) {
      seed = seed === void 0 ? randomBytes6(lengths.seed) : seed;
      return abytes4(seed, lengths.seed, "seed");
    }
    function isValidSecretKey(key) {
      return isBytes4(key) && key.length === lengths.secretKey;
    }
    function isValidPublicKey(key, zip215) {
      try {
        return !!Point2.fromBytes(key, zip215 === void 0 ? verifyOpts.zip215 : zip215);
      } catch (error) {
        return false;
      }
    }
    const utils2 = {
      getExtendedPublicKey: getExtendedPublicKey2,
      randomSecretKey,
      isValidSecretKey,
      isValidPublicKey,
      /**
       * Converts ed public key to x public key. Uses formula:
       * - ed25519:
       *   - `(u, v) = ((1+y)/(1-y), sqrt(-486664)*u/x)`
       *   - `(x, y) = (sqrt(-486664)*u/v, (u-1)/(u+1))`
       * - ed448:
       *   - `(u, v) = ((y-1)/(y+1), sqrt(156324)*u/x)`
       *   - `(x, y) = (sqrt(156324)*u/v, (1+u)/(1-u))`
       */
      toMontgomery(publicKey) {
        const {
          y
        } = Point2.fromBytes(publicKey);
        const size = lengths.publicKey;
        const is25519 = size === 32;
        if (!is25519 && size !== 57) throw new Error("only defined for 25519 and 448");
        const u = is25519 ? Fp2.div(_1n4 + y, _1n4 - y) : Fp2.div(y - _1n4, y + _1n4);
        return Fp2.toBytes(u);
      },
      toMontgomerySecret(secretKey) {
        const size = lengths.secretKey;
        abytes4(secretKey, size);
        const hashed = hash(secretKey.subarray(0, size));
        return adjustScalarBytes2(hashed).subarray(0, size);
      }
    };
    Object.freeze(lengths);
    Object.freeze(utils2);
    return Object.freeze({
      keygen: createKeygen(randomSecretKey, getPublicKey2),
      getPublicKey: getPublicKey2,
      sign: sign3,
      verify: verify3,
      utils: utils2,
      Point: Point2,
      lengths
    });
  }

  // ../../node_modules/@noble/curves/abstract/hash-to-curve.js
  function i2osp(value, length) {
    asafenumber(value);
    asafenumber(length);
    if (length < 0 || length > 4) throw new Error("invalid I2OSP length: " + length);
    if (value < 0 || value > 2 ** (8 * length) - 1) throw new Error("invalid I2OSP input: " + value);
    const res = Array.from({
      length
    }).fill(0);
    for (let i = length - 1; i >= 0; i--) {
      res[i] = value & 255;
      value = value >>> 8;
    }
    return new Uint8Array(res);
  }
  function strxor(a, b) {
    const arr = new Uint8Array(a.length);
    for (let i = 0; i < a.length; i++) {
      arr[i] = a[i] ^ b[i];
    }
    return arr;
  }
  function normDST(DST) {
    if (!isBytes4(DST) && typeof DST !== "string") throw new Error("DST must be Uint8Array or ascii string");
    const dst = typeof DST === "string" ? asciiToBytes(DST) : DST;
    if (dst.length === 0) throw new Error("DST must be non-empty");
    return dst;
  }
  function expand_message_xmd(msg, DST, lenInBytes, H) {
    abytes4(msg);
    asafenumber(lenInBytes);
    DST = normDST(DST);
    if (DST.length > 255) DST = H(concatBytes3(asciiToBytes("H2C-OVERSIZE-DST-"), DST));
    const {
      outputLen: b_in_bytes,
      blockLen: r_in_bytes
    } = H;
    const ell = Math.ceil(lenInBytes / b_in_bytes);
    if (lenInBytes > 65535 || ell > 255) throw new Error("expand_message_xmd: invalid lenInBytes");
    const DST_prime = concatBytes3(DST, i2osp(DST.length, 1));
    const Z_pad = new Uint8Array(r_in_bytes);
    const l_i_b_str = i2osp(lenInBytes, 2);
    const b = new Array(ell);
    const b_0 = H(concatBytes3(Z_pad, msg, l_i_b_str, i2osp(0, 1), DST_prime));
    b[0] = H(concatBytes3(b_0, i2osp(1, 1), DST_prime));
    for (let i = 1; i < ell; i++) {
      const args = [strxor(b_0, b[i - 1]), i2osp(i + 1, 1), DST_prime];
      b[i] = H(concatBytes3(...args));
    }
    const pseudo_random_bytes = concatBytes3(...b);
    return pseudo_random_bytes.slice(0, lenInBytes);
  }
  var _DST_scalar = "HashToScalar-";

  // ../../node_modules/@noble/curves/abstract/montgomery.js
  var _0n5 = BigInt(0);
  var _1n5 = BigInt(1);
  var _2n3 = BigInt(2);
  function validateOpts(curve) {
    validateObject(curve, {
      P: "bigint",
      type: "string",
      adjustScalarBytes: "function",
      powPminus2: "function"
    }, {
      randomBytes: "function"
    });
    return Object.freeze({
      ...curve
    });
  }
  function montgomery(curveDef) {
    const CURVE = validateOpts(curveDef);
    const {
      P: P2,
      type,
      adjustScalarBytes: adjustScalarBytes2,
      powPminus2,
      randomBytes: rand
    } = CURVE;
    const is25519 = type === "x25519";
    if (!is25519 && type !== "x448") throw new Error("invalid type");
    const randomBytes_ = rand === void 0 ? randomBytes3 : rand;
    const montgomeryBits = is25519 ? 255 : 448;
    const fieldLen = is25519 ? 32 : 56;
    const Gu = is25519 ? BigInt(9) : BigInt(5);
    const a24 = is25519 ? BigInt(121665) : BigInt(39081);
    const minScalar = is25519 ? _2n3 ** BigInt(254) : _2n3 ** BigInt(447);
    const maxAdded = is25519 ? BigInt(8) * _2n3 ** BigInt(251) - _1n5 : BigInt(4) * _2n3 ** BigInt(445) - _1n5;
    const maxScalar = minScalar + maxAdded + _1n5;
    const modP = n => mod(n, P2);
    const GuBytes = encodeU(Gu);
    function encodeU(u) {
      return numberToBytesLE(modP(u), fieldLen);
    }
    function decodeU(u) {
      const _u = copyBytes(abytes4(u, fieldLen, "uCoordinate"));
      if (is25519) _u[31] = _u[31] & 127;
      return modP(bytesToNumberLE(_u));
    }
    function decodeScalar(scalar) {
      return bytesToNumberLE(adjustScalarBytes2(copyBytes(abytes4(scalar, fieldLen, "scalar"))));
    }
    function scalarMult(scalar, u) {
      const pu = montgomeryLadder(decodeU(u), decodeScalar(scalar));
      if (pu === _0n5) throw new Error("invalid private or public key received");
      return encodeU(pu);
    }
    function scalarMultBase(scalar) {
      return scalarMult(scalar, GuBytes);
    }
    const getPublicKey2 = scalarMultBase;
    const getSharedSecret = scalarMult;
    function cswap(swap, x_2, x_3) {
      const dummy = modP(swap * (x_2 - x_3));
      x_2 = modP(x_2 - dummy);
      x_3 = modP(x_3 + dummy);
      return {
        x_2,
        x_3
      };
    }
    function montgomeryLadder(u, scalar) {
      aInRange("u", u, _0n5, P2);
      aInRange("scalar", scalar, minScalar, maxScalar);
      const k = scalar;
      const x_1 = u;
      let x_2 = _1n5;
      let z_2 = _0n5;
      let x_3 = u;
      let z_3 = _1n5;
      let swap = _0n5;
      for (let t = BigInt(montgomeryBits - 1); t >= _0n5; t--) {
        const k_t = k >> t & _1n5;
        swap = swap ^ k_t;
        ({
          x_2,
          x_3
        } = cswap(swap, x_2, x_3));
        ({
          x_2: z_2,
          x_3: z_3
        } = cswap(swap, z_2, z_3));
        swap = k_t;
        const A = x_2 + z_2;
        const AA = modP(A * A);
        const B2 = x_2 - z_2;
        const BB = modP(B2 * B2);
        const E = AA - BB;
        const C2 = x_3 + z_3;
        const D3 = x_3 - z_3;
        const DA = modP(D3 * A);
        const CB = modP(C2 * B2);
        const dacb = DA + CB;
        const da_cb = DA - CB;
        x_3 = modP(dacb * dacb);
        z_3 = modP(x_1 * modP(da_cb * da_cb));
        x_2 = modP(AA * BB);
        z_2 = modP(E * (AA + modP(a24 * E)));
      }
      ({
        x_2,
        x_3
      } = cswap(swap, x_2, x_3));
      ({
        x_2: z_2,
        x_3: z_3
      } = cswap(swap, z_2, z_3));
      const z2 = powPminus2(z_2);
      return modP(x_2 * z2);
    }
    const lengths = {
      secretKey: fieldLen,
      publicKey: fieldLen,
      seed: fieldLen
    };
    const randomSecretKey = seed => {
      seed = seed === void 0 ? randomBytes_(fieldLen) : seed;
      abytes4(seed, lengths.seed, "seed");
      return seed;
    };
    const utils2 = {
      randomSecretKey
    };
    Object.freeze(lengths);
    Object.freeze(utils2);
    return Object.freeze({
      keygen: createKeygen(randomSecretKey, getPublicKey2),
      getSharedSecret,
      getPublicKey: getPublicKey2,
      scalarMult,
      scalarMultBase,
      utils: utils2,
      GuBytes: GuBytes.slice(),
      lengths
    });
  }

  // ../../node_modules/@noble/curves/ed25519.js
  var _0n6 = /* @__PURE__ */BigInt(0);
  var _1n6 = /* @__PURE__ */BigInt(1);
  var _2n4 = /* @__PURE__ */BigInt(2);
  var _3n2 = /* @__PURE__ */BigInt(3);
  var _5n2 = /* @__PURE__ */BigInt(5);
  var _8n3 = /* @__PURE__ */BigInt(8);
  var ed25519_CURVE_p = /* @__PURE__ */BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
  var ed25519_CURVE2 = /* @__PURE__ */(() => ({
    p: ed25519_CURVE_p,
    n: BigInt("0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"),
    h: _8n3,
    a: BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffec"),
    d: BigInt("0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),
    Gx: BigInt("0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a"),
    Gy: BigInt("0x6666666666666666666666666666666666666666666666666666666666666658")
  }))();
  function ed25519_pow_2_252_3(x) {
    const _10n = BigInt(10),
      _20n = BigInt(20),
      _40n = BigInt(40),
      _80n = BigInt(80);
    const P2 = ed25519_CURVE_p;
    const x2 = x * x % P2;
    const b2 = x2 * x % P2;
    const b4 = pow22(b2, _2n4, P2) * b2 % P2;
    const b5 = pow22(b4, _1n6, P2) * x % P2;
    const b10 = pow22(b5, _5n2, P2) * b5 % P2;
    const b20 = pow22(b10, _10n, P2) * b10 % P2;
    const b40 = pow22(b20, _20n, P2) * b20 % P2;
    const b80 = pow22(b40, _40n, P2) * b40 % P2;
    const b160 = pow22(b80, _80n, P2) * b80 % P2;
    const b240 = pow22(b160, _80n, P2) * b80 % P2;
    const b250 = pow22(b240, _10n, P2) * b10 % P2;
    const pow_p_5_8 = pow22(b250, _2n4, P2) * x % P2;
    return {
      pow_p_5_8,
      b2
    };
  }
  function adjustScalarBytes(bytes) {
    bytes[0] = bytes[0] & 248;
    bytes[31] = bytes[31] & 127;
    bytes[31] = bytes[31] | 64;
    return bytes;
  }
  var ED25519_SQRT_M1 = /* @__PURE__ */BigInt("19681161376707505956807079304988542015446066515923890162744021073123829784752");
  function uvRatio2(u, v) {
    const P2 = ed25519_CURVE_p;
    const v3 = mod(v * v * v, P2);
    const v7 = mod(v3 * v3 * v, P2);
    const pow = ed25519_pow_2_252_3(u * v7).pow_p_5_8;
    let x = mod(u * v3 * pow, P2);
    const vx2 = mod(v * x * x, P2);
    const root1 = x;
    const root2 = mod(x * ED25519_SQRT_M1, P2);
    const useRoot1 = vx2 === u;
    const useRoot2 = vx2 === mod(-u, P2);
    const noRoot = vx2 === mod(-u * ED25519_SQRT_M1, P2);
    if (useRoot1) x = root1;
    if (useRoot2 || noRoot) x = root2;
    if (isNegativeLE(x, P2)) x = mod(-x, P2);
    return {
      isValid: useRoot1 || useRoot2,
      value: x
    };
  }
  var ed25519_Point = /* @__PURE__ */edwards(ed25519_CURVE2, {
    uvRatio: uvRatio2
  });
  var Fp = /* @__PURE__ */(() => ed25519_Point.Fp)();
  var Fn = /* @__PURE__ */(() => ed25519_Point.Fn)();
  function ed(opts) {
    return eddsa(ed25519_Point, sha5123, Object.assign({
      adjustScalarBytes,
      zip215: true
    }, opts));
  }
  var ed25519 = /* @__PURE__ */ed({});
  var x25519 = /* @__PURE__ */(() => {
    const P2 = ed25519_CURVE_p;
    return montgomery({
      P: P2,
      type: "x25519",
      powPminus2: x => {
        const {
          pow_p_5_8,
          b2
        } = ed25519_pow_2_252_3(x);
        return mod(pow22(pow_p_5_8, _3n2, P2) * b2, P2);
      },
      adjustScalarBytes
    });
  })();
  var SQRT_M1 = ED25519_SQRT_M1;
  var SQRT_AD_MINUS_ONE = /* @__PURE__ */BigInt("25063068953384623474111414158702152701244531502492656460079210482610430750235");
  var INVSQRT_A_MINUS_D = /* @__PURE__ */BigInt("54469307008909316920995813868745141605393597292927456921205312896311721017578");
  var ONE_MINUS_D_SQ = /* @__PURE__ */BigInt("1159843021668779879193775521855586647937357759715417654439879720876111806838");
  var D_MINUS_ONE_SQ = /* @__PURE__ */BigInt("40440834346308536858101042469323190826248399146238708352240133220865137265952");
  var invertSqrt = number => uvRatio2(_1n6, number);
  var MAX_255B = /* @__PURE__ */BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
  var bytes255ToNumberLE = bytes => Fp.create(bytesToNumberLE(bytes) & MAX_255B);
  function calcElligatorRistrettoMap(r0) {
    const {
      d
    } = ed25519_CURVE2;
    const P2 = ed25519_CURVE_p;
    const mod2 = n => Fp.create(n);
    const r = mod2(SQRT_M1 * r0 * r0);
    const Ns = mod2((r + _1n6) * ONE_MINUS_D_SQ);
    let c = BigInt(-1);
    const D3 = mod2((c - d * r) * mod2(r + d));
    let {
      isValid: Ns_D_is_sq,
      value: s
    } = uvRatio2(Ns, D3);
    let s_ = mod2(s * r0);
    if (!isNegativeLE(s_, P2)) s_ = mod2(-s_);
    if (!Ns_D_is_sq) s = s_;
    if (!Ns_D_is_sq) c = r;
    const Nt = mod2(c * (r - _1n6) * D_MINUS_ONE_SQ - D3);
    const s2 = s * s;
    const W0 = mod2((s + s) * D3);
    const W1 = mod2(Nt * SQRT_AD_MINUS_ONE);
    const W2 = mod2(_1n6 - s2);
    const W3 = mod2(_1n6 + s2);
    return new ed25519_Point(mod2(W0 * W3), mod2(W2 * W1), mod2(W1 * W3), mod2(W0 * W2));
  }
  var __RistrettoPoint = class __RistrettoPoint extends PrimeEdwardsPoint {
    constructor(ep) {
      super(ep);
    }
    /**
     * Create one Ristretto255 point from affine Edwards coordinates.
     * This wraps the internal Edwards representative directly and is not a
     * canonical ristretto255 decoding path.
     * Use `toBytes()` / `fromBytes()` if canonical ristretto255 bytes matter.
     */
    static fromAffine(ap) {
      return new __RistrettoPoint(ed25519_Point.fromAffine(ap));
    }
    assertSame(other) {
      if (!(other instanceof __RistrettoPoint)) throw new Error("RistrettoPoint expected");
    }
    init(ep) {
      return new __RistrettoPoint(ep);
    }
    static fromBytes(bytes) {
      abytes3(bytes, 32);
      const {
        a,
        d
      } = ed25519_CURVE2;
      const P2 = ed25519_CURVE_p;
      const mod2 = n => Fp.create(n);
      const s = bytes255ToNumberLE(bytes);
      if (!equalBytes(Fp.toBytes(s), bytes) || isNegativeLE(s, P2)) throw new Error("invalid ristretto255 encoding 1");
      const s2 = mod2(s * s);
      const u1 = mod2(_1n6 + a * s2);
      const u2 = mod2(_1n6 - a * s2);
      const u1_2 = mod2(u1 * u1);
      const u2_2 = mod2(u2 * u2);
      const v = mod2(a * d * u1_2 - u2_2);
      const {
        isValid,
        value: I2
      } = invertSqrt(mod2(v * u2_2));
      const Dx = mod2(I2 * u2);
      const Dy = mod2(I2 * Dx * v);
      let x = mod2((s + s) * Dx);
      if (isNegativeLE(x, P2)) x = mod2(-x);
      const y = mod2(u1 * Dy);
      const t = mod2(x * y);
      if (!isValid || isNegativeLE(t, P2) || y === _0n6) throw new Error("invalid ristretto255 encoding 2");
      return new __RistrettoPoint(new ed25519_Point(x, y, _1n6, t));
    }
    /**
     * Converts ristretto-encoded string to ristretto point.
     * Described in [RFC9496](https://www.rfc-editor.org/rfc/rfc9496#name-decode).
     * @param hex - Ristretto-encoded 32 bytes. Not every 32-byte string is valid ristretto encoding
     */
    static fromHex(hex3) {
      return __RistrettoPoint.fromBytes(hexToBytes2(hex3));
    }
    /**
     * Encodes ristretto point to Uint8Array.
     * Described in [RFC9496](https://www.rfc-editor.org/rfc/rfc9496#name-encode).
     */
    toBytes() {
      let {
        X,
        Y,
        Z,
        T: T2
      } = this.ep;
      const P2 = ed25519_CURVE_p;
      const mod2 = n => Fp.create(n);
      const u1 = mod2(mod2(Z + Y) * mod2(Z - Y));
      const u2 = mod2(X * Y);
      const u2sq = mod2(u2 * u2);
      const {
        value: invsqrt
      } = invertSqrt(mod2(u1 * u2sq));
      const D1 = mod2(invsqrt * u1);
      const D22 = mod2(invsqrt * u2);
      const zInv = mod2(D1 * D22 * T2);
      let D3;
      if (isNegativeLE(T2 * zInv, P2)) {
        let _x = mod2(Y * SQRT_M1);
        let _y = mod2(X * SQRT_M1);
        X = _x;
        Y = _y;
        D3 = mod2(D1 * INVSQRT_A_MINUS_D);
      } else {
        D3 = D22;
      }
      if (isNegativeLE(X * zInv, P2)) Y = mod2(-Y);
      let s = mod2((Z - Y) * D3);
      if (isNegativeLE(s, P2)) s = mod2(-s);
      return Fp.toBytes(s);
    }
    /**
     * Compares two Ristretto points.
     * Described in [RFC9496](https://www.rfc-editor.org/rfc/rfc9496#name-equals).
     */
    equals(other) {
      this.assertSame(other);
      const {
        X: X1,
        Y: Y1
      } = this.ep;
      const {
        X: X2,
        Y: Y2
      } = other.ep;
      const mod2 = n => Fp.create(n);
      const one = mod2(X1 * Y2) === mod2(Y1 * X2);
      const two = mod2(Y1 * Y2) === mod2(X1 * X2);
      return one || two;
    }
    is0() {
      return this.equals(__RistrettoPoint.ZERO);
    }
  };
  // Do NOT change syntax: the following gymnastics is done,
  // because typescript strips comments, which makes bundlers disable tree-shaking.
  // prettier-ignore
  __publicField(__RistrettoPoint, "BASE", /* @__PURE__ */(() => new __RistrettoPoint(ed25519_Point.BASE))());
  // prettier-ignore
  __publicField(__RistrettoPoint, "ZERO", /* @__PURE__ */(() => new __RistrettoPoint(ed25519_Point.ZERO))());
  // prettier-ignore
  __publicField(__RistrettoPoint, "Fp", /* @__PURE__ */(() => Fp)());
  // prettier-ignore
  __publicField(__RistrettoPoint, "Fn", /* @__PURE__ */(() => Fn)());
  var _RistrettoPoint = __RistrettoPoint;
  Object.freeze(_RistrettoPoint.BASE);
  Object.freeze(_RistrettoPoint.ZERO);
  Object.freeze(_RistrettoPoint.prototype);
  Object.freeze(_RistrettoPoint);
  var ristretto255_hasher = Object.freeze({
    Point: _RistrettoPoint,
    /**
    * Spec: https://www.rfc-editor.org/rfc/rfc9380.html#name-hashing-to-ristretto255. Caveats:
    * * There are no test vectors
    * * encodeToCurve / mapToCurve is undefined
    * * mapToCurve would be `calcElligatorRistrettoMap(scalars[0])`, not ristretto255_map!
    * * hashToScalar is undefined too, so we just use OPRF implementation
    * * We cannot re-use 'createHasher', because ristretto255_map is different algorithm/RFC
      (os2ip -> bytes255ToNumberLE)
    * * mapToCurve == calcElligatorRistrettoMap, hashToCurve == ristretto255_map
    * * hashToScalar is undefined in RFC9380 for ristretto, so we use the OPRF
      version here. Using `bytes255ToNumblerLE` will create a different result
      if we use `bytes255ToNumberLE` as os2ip
    * * current version is closest to spec.
    */
    hashToCurve(msg, options) {
      const DST = options?.DST === void 0 ? "ristretto255_XMD:SHA-512_R255MAP_RO_" : options.DST;
      const xmd = expand_message_xmd(msg, DST, 64, sha5123);
      return ristretto255_hasher.deriveToCurve(xmd);
    },
    hashToScalar(msg, options = {
      DST: _DST_scalar
    }) {
      const xmd = expand_message_xmd(msg, options.DST, 64, sha5123);
      return Fn.create(bytesToNumberLE(xmd));
    },
    /**
     * HashToCurve-like construction based on RFC 9496 (Element Derivation).
     * Converts 64 uniform random bytes into a curve point.
     *
     * WARNING: This represents an older hash-to-curve construction from before
     * RFC 9380 was finalized.
     * It was later reused as a component in the newer
     * `hash_to_ristretto255` function defined in RFC 9380.
     */
    deriveToCurve(bytes) {
      abytes3(bytes, 64);
      const r1 = bytes255ToNumberLE(bytes.subarray(0, 32));
      const R1 = calcElligatorRistrettoMap(r1);
      const r2 = bytes255ToNumberLE(bytes.subarray(32, 64));
      const R2 = calcElligatorRistrettoMap(r2);
      return new _RistrettoPoint(R1.add(R2));
    }
  });

  // ../protocol/dist/provisionProgress.js
  var PROVISION_LADDER = PROVISION_PHASES.filter(p => p !== "failed");

  // ../protocol/dist/maintainerCa.js
  var MAINTAINER_PINNED_MANDATE_HASH = "5016749377de07fd3296e8207539bbe52b40fb58f971d946f4cc8990c7e801ae";

  // ../../node_modules/@ibisllc/maintainers/dist/crypto.js
  function hexToBytes4(hex3) {
    if (hex3.length % 2 !== 0) throw new Error("hex string has odd length");
    const out = new Uint8Array(hex3.length / 2);
    for (let i = 0; i < hex3.length; i += 2) {
      const high = parseHexDigit(hex3.charCodeAt(i));
      const low = parseHexDigit(hex3.charCodeAt(i + 1));
      if (high === -1 || low === -1) throw new Error("invalid hex character");
      out[i / 2] = high << 4 | low;
    }
    return out;
  }
  function bytesToHex4(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      s += (b < 16 ? "0" : "") + b.toString(16);
    }
    return s;
  }
  function parseHexDigit(c) {
    if (c >= 48 && c <= 57) return c - 48;
    if (c >= 97 && c <= 102) return c - 97 + 10;
    if (c >= 65 && c <= 70) return c - 65 + 10;
    return -1;
  }
  function verify2(signatureHex, message, pubKeyHex) {
    try {
      return ed25519.verify(hexToBytes4(signatureHex), message, hexToBytes4(pubKeyHex));
    } catch {
      return false;
    }
  }
  function sha256Hex(bytes) {
    return bytesToHex4(sha2562(bytes));
  }

  // ../../node_modules/@ibisllc/maintainers/dist/canonical.js
  var SEP = "|";
  var TAG_PREFIX = "maintainers";
  var VERSION = "v1";
  var CanonicalBytesError = class extends Error {
    constructor(field, reason, message) {
      super(message);
      __publicField(this, "field");
      __publicField(this, "reason");
      this.field = field;
      this.reason = reason;
      this.name = "CanonicalBytesError";
    }
  };
  function validateField2(name, value) {
    for (let i = 0; i < value.length; i++) {
      const c = value.charCodeAt(i);
      if (c === 124) {
        throw new CanonicalBytesError(name, "contains-separator", `field "${name}" contains the canonical-bytes separator '|' at index ${i}`);
      }
      if (c <= 31 || c === 127) {
        throw new CanonicalBytesError(name, "contains-control-char", `field "${name}" contains control character 0x${c.toString(16).padStart(2, "0")} at index ${i}`);
      }
    }
  }
  function joinTagged(kind, parts) {
    const tag = `${TAG_PREFIX}/${kind}/${VERSION}`;
    const all = [tag, ...parts];
    for (let i = 1; i < all.length; i++) {
      const p = all[i];
      if (p === void 0) {
        throw new CanonicalBytesError(`position ${i}`, "wrong-shape", `canonical-bytes part at position ${i} is undefined`);
      }
    }
    return new TextEncoder().encode(all.join(SEP));
  }
  function canonicalCaEndorsement(e) {
    validateField2("endorsementId", e.endorsementId);
    validateField2("track", e.track);
    validateHex("caPubkey", e.caPubkey, 64);
    validateField2("scope", e.scope);
    validateField2("notBefore", e.notBefore);
    validateField2("notAfter", e.notAfter);
    validateField2("issuedAt", e.issuedAt);
    validateHex("signedBy", e.signedBy, 64);
    return joinTagged("ca-endorsement", [e.endorsementId, e.track, e.caPubkey, e.scope, e.notBefore, e.notAfter, e.issuedAt, e.signedBy]);
  }
  function validateHex(name, value, length) {
    if (typeof value !== "string") {
      throw new CanonicalBytesError(name, "wrong-shape", `field "${name}" must be a string`);
    }
    if (value.length !== length) {
      throw new CanonicalBytesError(name, "wrong-shape", `field "${name}" must be exactly ${length} hex characters; got ${value.length}`);
    }
    for (let i = 0; i < value.length; i++) {
      const c = value.charCodeAt(i);
      const ok = c >= 48 && c <= 57 || c >= 97 && c <= 102;
      if (!ok) {
        throw new CanonicalBytesError(name, "wrong-shape", `field "${name}" must be lower-case hex; offending char at index ${i}`);
      }
    }
  }
  function validateNoComma(name, value) {
    validateField2(name, value);
    const idx = value.indexOf(",");
    if (idx !== -1) {
      throw new CanonicalBytesError(name, "wrong-shape", `field "${name}" must not contain ',' (it is embedded in a comma-joined slot) at index ${idx}`);
    }
  }
  function canonicalUint(name, n) {
    if (typeof n !== "number" || !Number.isInteger(n) || n < 0 || n > Number.MAX_SAFE_INTEGER) {
      throw new CanonicalBytesError(name, "wrong-shape", `field "${name}" must be a non-negative safe integer; got ${String(n)}`);
    }
    return String(n);
  }
  function canonicalMandate(m) {
    if (m.kind !== "Mandate" || m.version !== 1) {
      throw new CanonicalBytesError("kind/version", "wrong-shape", "not a Mandate envelope");
    }
    validateField2("mandateId", m.mandateId);
    validateField2("track", m.track);
    validateHex("holder", m.holder, 64);
    validateField2("issuedAt", m.issuedAt);
    validateField2("expiresAt", m.expiresAt);
    for (const s of m.successors) validateHex("successor", s, 64);
    if (m.approvalRule.kind !== "threshold") {
      throw new CanonicalBytesError("approvalRule.kind", "wrong-shape", 'approvalRule.kind must be "threshold"');
    }
    const threshold = canonicalUint("approvalRule.threshold", m.approvalRule.threshold);
    const minSucc = canonicalUint("minSuccessors", m.minSuccessors);
    const maxDur = canonicalUint("maxDurationSeconds", m.maxDurationSeconds);
    const defDur = canonicalUint("defaultDurationSeconds", m.defaultDurationSeconds);
    const p = m.project;
    const projName = p?.name ?? "";
    const projContact = p?.contact ?? "";
    const projHome = p?.homepage ?? "";
    const projTracks = p?.tracks ?? [];
    validateField2("project.name", projName);
    validateField2("project.contact", projContact);
    validateField2("project.homepage", projHome);
    for (const t of projTracks) validateNoComma("project.track", t);
    validateHex("signedBy", m.signedBy, 64);
    return joinTaggedMandate("mandate", [m.mandateId, m.track, m.holder, m.issuedAt, m.expiresAt, m.successors.join(","), threshold, minSucc, maxDur, defDur, projName, projContact, projHome, projTracks.join(","), m.signedBy]);
  }
  function joinTaggedMandate(kind, parts) {
    const tag = `${TAG_PREFIX}/${kind}/v1`;
    const all = [tag, ...parts];
    for (let i = 1; i < all.length; i++) {
      const part = all[i];
      if (part === void 0) {
        throw new CanonicalBytesError(`position ${i}`, "wrong-shape", `canonical-bytes part at position ${i} is undefined`);
      }
    }
    return new TextEncoder().encode(all.join(SEP));
  }
  function mandatePinHash(m) {
    return sha256Hex(canonicalMandate(m));
  }

  // ../../node_modules/@ibisllc/maintainers/dist/verifier.js
  function isMandateShape(m) {
    if (typeof m !== "object" || m === null) return false;
    const x = m;
    return x.kind === "Mandate" && x.version === 1 && typeof x.mandateId === "string" && typeof x.track === "string" && typeof x.holder === "string" && typeof x.issuedAt === "string" && typeof x.expiresAt === "string" && Array.isArray(x.successors) && typeof x.approvalRule === "object" && x.approvalRule !== null && typeof x.minSuccessors === "number" && typeof x.maxDurationSeconds === "number" && typeof x.signedBy === "string" && Array.isArray(x.signatures);
  }
  function canonicalOrNull(m) {
    try {
      return canonicalMandate(m);
    } catch {
      return null;
    }
  }
  function pinHashOrNull(m) {
    try {
      return mandatePinHash(m);
    } catch {
      return null;
    }
  }
  function windowMs(issuedAt, expiresAt) {
    const i = Date.parse(issuedAt);
    const e = Date.parse(expiresAt);
    if (!isFinite(i) || !isFinite(e)) return null;
    return e - i;
  }
  function allSignaturesValid(m) {
    const bytes = canonicalOrNull(m);
    if (bytes === null) return false;
    if (m.signatures.length === 0) return false;
    for (const s of m.signatures) {
      if (typeof s?.pubkey !== "string" || typeof s?.sig !== "string") return false;
      if (!verify2(s.sig, bytes, s.pubkey)) return false;
    }
    return true;
  }
  function verifyForwardStep(pred, m) {
    if (!isMandateShape(m)) return "envelope-shape-invalid";
    if (m.track !== pred.track) return "wrong-track";
    const w = windowMs(m.issuedAt, m.expiresAt);
    if (w === null) return "envelope-shape-invalid";
    if (w <= 0) return "expires-before-issuance";
    if (Date.parse(m.issuedAt) < Date.parse(pred.issuedAt)) return "issued-before-predecessor";
    if (!allSignaturesValid(m)) return "signature-invalid";
    const signerPubkeys = m.signatures.map(s => s.pubkey);
    if (!signerPubkeys.includes(m.signedBy)) return "signed-by-not-in-signatures";
    const successorSet = new Set(pred.successors);
    for (const pk of signerPubkeys) {
      if (!successorSet.has(pk)) return "signer-not-in-successor-set";
    }
    const distinctAuthorised = /* @__PURE__ */new Set();
    for (const pk of signerPubkeys) {
      if (successorSet.has(pk)) distinctAuthorised.add(pk);
    }
    if (pred.approvalRule.kind !== "threshold" || !Number.isInteger(pred.approvalRule.threshold) || pred.approvalRule.threshold < 1 || distinctAuthorised.size < pred.approvalRule.threshold) {
      return "approval-threshold-unmet";
    }
    if (m.successors.length < pred.minSuccessors) return "under-min-successors";
    if (!Number.isInteger(pred.maxDurationSeconds) || pred.maxDurationSeconds < 0 || w > pred.maxDurationSeconds * 1e3) {
      return "over-max-duration";
    }
    return null;
  }
  function verifyMandateChainFromPin(pinnedHash, mandates) {
    const base = {
      pin: pinnedHash,
      root: null,
      validMandates: [],
      rejections: []
    };
    if (typeof pinnedHash !== "string" || pinnedHash.length === 0) {
      return {
        ...base,
        rootError: "no-pin"
      };
    }
    let rootIdx = -1;
    for (let i = 0; i < mandates.length; i++) {
      const m = mandates[i];
      if (!isMandateShape(m)) continue;
      if (pinHashOrNull(m) === pinnedHash) {
        rootIdx = i;
        break;
      }
    }
    if (rootIdx === -1) {
      return {
        ...base,
        rootError: "pin-not-in-log"
      };
    }
    const root = mandates[rootIdx];
    if (!isMandateShape(root)) return {
      ...base,
      rootError: "root-shape-invalid"
    };
    const rw = windowMs(root.issuedAt, root.expiresAt);
    if (rw === null) return {
      ...base,
      rootError: "root-shape-invalid"
    };
    if (rw <= 0) return {
      ...base,
      rootError: "root-expires-before-issuance"
    };
    if (!allSignaturesValid(root)) return {
      ...base,
      rootError: "root-signature-invalid"
    };
    if (!root.signatures.some(s => s.pubkey === root.signedBy)) {
      return {
        ...base,
        rootError: "root-not-self-signed"
      };
    }
    const accepted = [root];
    const rejections = [];
    const seenIds = /* @__PURE__ */new Set([root.mandateId]);
    for (let i = rootIdx + 1; i < mandates.length; i++) {
      const m = mandates[i];
      if (!isMandateShape(m) || m.track !== root.track) {
        if (isMandateShape(m) && m.track !== root.track) continue;
        if (!isMandateShape(m)) continue;
      }
      if (seenIds.has(m.mandateId)) {
        rejections.push({
          mandate: m,
          reason: "duplicate-mandate-id"
        });
        continue;
      }
      const pred = accepted[accepted.length - 1];
      const fail3 = verifyForwardStep(pred, m);
      if (fail3 === null) {
        accepted.push(m);
        seenIds.add(m.mandateId);
      } else {
        rejections.push({
          mandate: m,
          reason: fail3
        });
      }
    }
    return {
      pin: pinnedHash,
      root,
      validMandates: accepted,
      rejections
    };
  }
  function currentAuthority(chain, now) {
    const nowMs = now.getTime();
    for (let i = chain.validMandates.length - 1; i >= 0; i--) {
      const m = chain.validMandates[i];
      const issued = Date.parse(m.issuedAt);
      const expiry = Date.parse(m.expiresAt);
      if (isFinite(issued) && isFinite(expiry) && issued <= nowMs && nowMs < expiry) {
        return {
          holder: m.holder,
          mandate: m,
          successors: m.successors
        };
      }
    }
    return null;
  }

  // ../../node_modules/@ibisllc/maintainers/dist/caEndorsement.js
  var DEFAULT_CLOCK_SKEW_MS = 5 * 60 * 1e3;
  function verifyOne(e, caChain, now, skewMs) {
    if (e.kind !== "CaEndorsement" || e.version !== 1) {
      return {
        ok: false,
        reason: "wrong-envelope"
      };
    }
    const nb = Date.parse(e.notBefore);
    const na = Date.parse(e.notAfter);
    if (!isFinite(nb) || !isFinite(na) || na <= nb) {
      return {
        ok: false,
        reason: "lease-window-malformed"
      };
    }
    const nowMs = now.getTime();
    if (nowMs < nb - skewMs) return {
      ok: false,
      reason: "lease-not-yet"
    };
    if (nowMs >= na + skewMs) return {
      ok: false,
      reason: "lease-expired"
    };
    let bytes;
    try {
      bytes = canonicalCaEndorsement(e);
    } catch (err2) {
      return {
        ok: false,
        reason: "signature-invalid",
        detail: `canonical-bytes: ${err2 instanceof Error ? err2.message : String(err2)}`
      };
    }
    for (let i = 0; i < e.signatures.length; i++) {
      const s = e.signatures[i];
      if (!verify2(s.sig, bytes, s.pubkey)) {
        return {
          ok: false,
          reason: "signature-invalid",
          detail: `signature ${i}`
        };
      }
    }
    const authority = currentAuthority(caChain, now);
    if (!authority) return {
      ok: false,
      reason: "no-ca-authority-at-now"
    };
    const signerPubkeys = new Set(e.signatures.map(s => s.pubkey));
    if (!signerPubkeys.has(e.signedBy)) {
      return {
        ok: false,
        reason: "signer-not-authorized",
        detail: "signedBy not present in signatures"
      };
    }
    if (e.signedBy !== authority.holder) {
      return {
        ok: false,
        reason: "signer-not-authorized",
        detail: `signedBy ${e.signedBy} is not the v2 ca authority at now (${authority.holder})`
      };
    }
    return {
      ok: true
    };
  }
  function verifyCaEndorsements(endorsements, caChain, now, opts = {}) {
    const skewMs = opts.clockSkewMs ?? DEFAULT_CLOCK_SKEW_MS;
    const validEndorsements = [];
    const rejections = [];
    for (const e of endorsements) {
      const r = verifyOne(e, caChain, now, skewMs);
      if (r.ok) validEndorsements.push(e);else rejections.push({
        endorsement: e,
        reason: r.reason,
        detail: r.detail
      });
    }
    let current = null;
    for (const e of validEndorsements) {
      if (!current || Date.parse(e.issuedAt) > Date.parse(current.issuedAt)) {
        current = e;
      }
    }
    return {
      endorsements,
      validEndorsements,
      rejections,
      currentCaPubkey: current ? current.caPubkey : null
    };
  }
  function authorizedCaKeys(endorsements, caChain, now, opts = {}) {
    const {
      validEndorsements
    } = verifyCaEndorsements(endorsements, caChain, now, opts);
    const seen = /* @__PURE__ */new Set();
    const out = [];
    for (const e of validEndorsements) {
      if (!seen.has(e.caPubkey)) {
        seen.add(e.caPubkey);
        out.push(e.caPubkey);
      }
    }
    return out;
  }

  // ../../node_modules/@noble/post-quantum/node_modules/@noble/hashes/utils.js
  function isBytes5(a) {
    return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
  }
  var atitle = title => title ? `"${title}" ` : "";
  function anumber3(n, title = "") {
    if (typeof n !== "number") throw new TypeError(atitle(title) + "expected number, got " + typeof n);
    if (!Number.isSafeInteger(n) || n < 0) throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
    return n;
  }
  function abool2(value, title = "") {
    if (typeof value !== "boolean") throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
    return value;
  }
  function abytes5(value, length, title = "") {
    if (isBytes5(value) && (length === void 0 || value.length === length)) return value;
    if (length !== void 0) anumber3(length, "length");
    const bytes = isBytes5(value);
    const ofLen = length !== void 0 ? ` of length ${length}` : "";
    const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
    const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
    if (!bytes) throw new TypeError(message);
    throw new RangeError(message);
  }
  function ahash(h2) {
    if (typeof h2 !== "function" || typeof h2.create !== "function") throw new TypeError("expected hash wrapped by utils.createHasher");
    anumber3(h2.outputLen);
    anumber3(h2.blockLen);
    if (h2.outputLen < 1 || h2.blockLen < 1) throw new Error("hash blockLen / outputLen must be >= 1");
  }
  var aobject = (value, label) => {
    if (value === null || typeof value !== "object" || Array.isArray(value)) throw new TypeError((label === "object" ? "" : `"${label}" `) + "expected object, got type=" + typeof value);
  };
  var aopts = (value, label) => {
    aobject(value, label);
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) throw new TypeError(`"${label}" expected plain object`);
    if (Object.hasOwn(value, "__proto__")) throw new TypeError(`"${label}.__proto__" is not allowed`);
  };
  function aexists3(instance, checkFinished = true) {
    if (instance.destroyed) throw new Error("hash was destroyed");
    if (checkFinished && instance.finished) throw new Error("digest() was already called");
  }
  function aoutput3(out, instance) {
    abytes5(out, void 0, "output");
    const min = instance.outputLen;
    if (!(out.length >= min)) {
      throw new RangeError('"output" expected length >= ' + min);
    }
  }
  function u32(arr) {
    return new Uint32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
  }
  function clean3(...arrays) {
    for (let i = 0; i < arrays.length; i++) {
      arrays[i].fill(0);
    }
  }
  var isLE = /* @__PURE__ */(() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
  function byteSwap(word) {
    return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
  }
  function byteSwap32(arr) {
    for (let i = 0; i < arr.length; i++) {
      arr[i] = byteSwap(arr[i]);
    }
    return arr;
  }
  var swap32IfBE = isLE ? u => u : byteSwap32;
  var hasHexBuiltin2 = /* @__PURE__ */(() =>
  // @ts-ignore
  typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function")();
  var hexes2 = /* @__PURE__ */Array.from({
    length: 256
  }, (_, i) => i.toString(16).padStart(2, "0"));
  function bytesToHex5(bytes) {
    abytes5(bytes);
    if (hasHexBuiltin2) return bytes.toHex();
    let hex3 = "";
    for (let i = 0; i < bytes.length; i++) {
      hex3 += hexes2[bytes[i]];
    }
    return hex3;
  }
  function concatBytes4(...arrays) {
    let sum = 0;
    for (let i = 0; i < arrays.length; i++) {
      const a = arrays[i];
      abytes5(a);
      sum += a.length;
    }
    const res = new Uint8Array(sum);
    for (let i = 0, pad = 0; i < arrays.length; i++) {
      const a = arrays[i];
      res.set(a, pad);
      pad += a.length;
    }
    return res;
  }
  function checkOpts(defaults, opts, title = "opts") {
    aopts(defaults, "defaults");
    if (opts !== void 0) aopts(opts, title);
    const merged = Object.assign(/* @__PURE__ */Object.create(null), defaults, opts);
    return merged;
  }
  function createHasher4(hashCons, info = {}) {
    if (typeof hashCons !== "function") throw new TypeError('"hashCons" expected function, got type=' + typeof hashCons);
    info = checkOpts({}, info, "info");
    const hashC = (msg, opts) => hashCons(opts).update(msg).digest();
    const tmp = hashCons(void 0);
    hashC.outputLen = tmp.outputLen;
    hashC.blockLen = tmp.blockLen;
    hashC.canXOF = tmp.canXOF;
    hashC.create = opts => hashCons(opts);
    Object.assign(hashC, info);
    return Object.freeze(hashC);
  }
  function randomBytes4(bytesLength = 32) {
    anumber3(bytesLength, "bytesLength");
    const cr2 = typeof globalThis === "object" ? globalThis.crypto : null;
    if (typeof cr2?.getRandomValues !== "function") throw new Error("crypto.getRandomValues must be defined");
    if (bytesLength > 65536) throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
    return cr2.getRandomValues(new Uint8Array(bytesLength));
  }
  var oidNist2 = suffix => ({
    // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
    // Larger suffix values would need base-128 OID encoding and a different length byte.
    oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
  });

  // ../../node_modules/@noble/post-quantum/node_modules/@noble/curves/utils.js
  function aobject2(value, title = "object") {
    if (value === null || typeof value !== "object" || Array.isArray(value)) throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
    return value;
  }
  var atitle2 = title => title ? `"${title}" ` : "";
  function abool3(value, title = "") {
    if (typeof value !== "boolean") throw new TypeError(atitle2(title) + "expected boolean, got type=" + typeof value);
    return value;
  }
  function validateObject2(object, fields = {}, optFields = {}, title = "object") {
    aobject2(object, title);
    aobject2(fields, "fields");
    aobject2(optFields, "optFields");
    function checkField(fieldName, expectedType, isOpt) {
      const label = title === "object" ? `param "${String(fieldName)}"` : `"${title}.${String(fieldName)}"`;
      const val = object[fieldName];
      if (!Object.hasOwn(object, fieldName) && (isOpt ? val !== void 0 : expectedType !== "function")) {
        throw new TypeError(`${label} is invalid: expected own property`);
      }
      if (isOpt && val === void 0) return;
      const current = typeof val;
      if (current !== expectedType || val === null) throw new TypeError(`${label} is invalid: expected ${expectedType}, got ${current}`);
    }
    const iter = (f, isOpt) => Object.entries(f).forEach(([k, v]) => checkField(k, v, isOpt));
    iter(fields, false);
    iter(optFields, true);
  }

  // ../../node_modules/@noble/post-quantum/node_modules/@noble/hashes/_u64.js
  var U32_MASK643 = /* @__PURE__ */(() => BigInt(2 ** 32 - 1))();
  var _32n3 = /* @__PURE__ */BigInt(32);
  function fromBig3(n, le = false) {
    if (le) return {
      h: Number(n & U32_MASK643),
      l: Number(n >> _32n3 & U32_MASK643)
    };
    return {
      h: Number(n >> _32n3 & U32_MASK643) | 0,
      l: Number(n & U32_MASK643) | 0
    };
  }
  function split3(lst, le = false) {
    const len = lst.length;
    let Ah = new Uint32Array(len);
    let Al = new Uint32Array(len);
    for (let i = 0; i < len; i++) {
      const {
        h: h2,
        l
      } = fromBig3(lst[i], le);
      [Ah[i], Al[i]] = [h2, l];
    }
    return [Ah, Al];
  }

  // ../../node_modules/@noble/post-quantum/node_modules/@noble/curves/abstract/fft.js
  function checkU32(n, title = "n") {
    if (typeof n !== "number") throw new TypeError(`wrong u32 integer "${title}": expected number, got type=${typeof n}`);
    if (!Number.isSafeInteger(n) || n < 0 || n > 4294967295) throw new RangeError(`wrong u32 integer "${title}": expected 0..4294967295, got ${n}`);
    return n;
  }
  function isPowerOfTwo(x) {
    checkU32(x, "x");
    return (x & x - 1) === 0 && x !== 0;
  }
  function reverseBits(n, bits) {
    checkU32(n);
    if (typeof bits !== "number") throw new TypeError('"bits" expected number, got type=' + typeof bits);
    if (!Number.isSafeInteger(bits) || bits < 0 || bits > 32) throw new Error(`expected integer 0 <= bits <= 32, got ${bits}`);
    let reversed = 0;
    for (let i = 0; i < bits; i++, n = n >>> 1) reversed = reversed << 1 | n & 1;
    return reversed >>> 0;
  }
  function log2(n) {
    checkU32(n);
    return 31 - Math.clz32(n);
  }
  function bitReversalInplace(values) {
    if (!values || typeof values !== "object" || typeof values.length !== "number") throw new TypeError('"values" expected array-like, got type=' + typeof values);
    const n = values.length;
    if (!isPowerOfTwo(n)) throw new Error("expected positive power-of-two length, got " + n);
    const bits = log2(n);
    for (let i = 0; i < n; i++) {
      const j = reverseBits(i, bits);
      if (i < j) {
        const tmp = values[i];
        values[i] = values[j];
        values[j] = tmp;
      }
    }
    return values;
  }
  var FFTCore = (F2, coreOpts) => {
    validateObject2(coreOpts, {
      N: "number",
      roots: "object",
      dit: "boolean"
    }, {
      invertButterflies: "boolean",
      skipStages: "number",
      brp: "boolean"
    }, "coreOpts");
    const {
      N: N3,
      roots,
      dit,
      invertButterflies = false,
      skipStages = 0,
      brp = true
    } = coreOpts;
    checkU32(N3, "coreOpts.N");
    const bits = log2(N3);
    if (!isPowerOfTwo(N3)) throw new Error("FFT: Polynomial size should be power of two");
    checkU32(skipStages, "coreOpts.skipStages");
    const maxSkipStages = bits === 0 ? 0 : bits - 1;
    if (skipStages > maxSkipStages) throw new Error(`FFT: wrong skipStages: expected 0 <= skipStages <= ${maxSkipStages}`);
    if (roots.length !== N3) throw new Error(`FFT: wrong roots length: expected ${N3}, got ${roots.length}`);
    const isDit = dit !== invertButterflies;
    return values => {
      if (values.length !== N3) throw new Error("FFT: wrong Polynomial length");
      if (dit && brp) bitReversalInplace(values);
      for (let i = 0, g = 1; i < bits - skipStages; i++) {
        const s = dit ? i + 1 + skipStages : bits - i;
        const m = 1 << s;
        const m2 = m >> 1;
        const stride = N3 >> s;
        for (let k = 0; k < N3; k += m) {
          for (let j = 0, grp = g++; j < m2; j++) {
            const rootPos = invertButterflies ? dit ? N3 - grp : grp : j * stride;
            const i0 = k + j;
            const i1 = k + j + m2;
            const omega = roots[rootPos];
            const b = values[i1];
            const a = values[i0];
            if (isDit) {
              const t = F2.mul(b, omega);
              values[i0] = F2.add(a, t);
              values[i1] = F2.sub(a, t);
            } else if (invertButterflies) {
              values[i0] = F2.add(b, a);
              values[i1] = F2.mul(F2.sub(b, a), omega);
            } else {
              values[i0] = F2.add(a, b);
              values[i1] = F2.mul(F2.sub(a, b), omega);
            }
          }
        }
      }
      if (!dit && brp) bitReversalInplace(values);
      return values;
    };
  };

  // ../../node_modules/@noble/post-quantum/node_modules/@noble/hashes/sha3.js
  var _0n7 = BigInt(0);
  var _1n7 = BigInt(1);
  var _2n5 = BigInt(2);
  var _7n2 = BigInt(7);
  var _256n = BigInt(256);
  var _0x71n = BigInt(113);
  var SHA3_PI = [];
  var SHA3_ROTL = [];
  var _SHA3_IOTA = [];
  for (let round = 0, R2 = _1n7, x = 1, y = 0; round < 24; round++) {
    [x, y] = [y, (2 * x + 3 * y) % 5];
    SHA3_PI.push(2 * (5 * y + x));
    SHA3_ROTL.push((round + 1) * (round + 2) / 2 % 64);
    let t = _0n7;
    for (let j = 0; j < 7; j++) {
      R2 = (R2 << _1n7 ^ (R2 >> _7n2) * _0x71n) % _256n;
      if (R2 & _2n5) t = t ^ _1n7 << (_1n7 << BigInt(j)) - _1n7;
    }
    _SHA3_IOTA.push(t);
  }
  var IOTAS = split3(_SHA3_IOTA, true);
  var SHA3_IOTA_H = IOTAS[0];
  var SHA3_IOTA_L = IOTAS[1];
  var rotlSH = (h2, l, s) => h2 << s | l >>> 32 - s;
  var rotlSL = (h2, l, s) => l << s | h2 >>> 32 - s;
  var rotlBH = (h2, l, s) => l << s - 32 | h2 >>> 64 - s;
  var rotlBL = (h2, l, s) => h2 << s - 32 | l >>> 64 - s;
  var rotlH = (h2, l, s) => s > 32 ? rotlBH(h2, l, s) : rotlSH(h2, l, s);
  var rotlL = (h2, l, s) => s > 32 ? rotlBL(h2, l, s) : rotlSL(h2, l, s);
  var B = new Uint32Array(5 * 2);
  function keccakP(s, rounds = 24) {
    if (!(s instanceof Uint32Array)) throw new TypeError('"s" expected Uint32Array(50), got type=' + typeof s);
    if (s.length !== 50) throw new RangeError('"s" expected Uint32Array(50), got length=' + s.length);
    anumber3(rounds, "rounds");
    if (rounds < 1 || rounds > 24) throw new Error('"rounds" expected integer 1..24');
    for (let round = 24 - rounds; round < 24; round++) {
      for (let x = 0; x < 10; x++) B[x] = s[x] ^ s[x + 10] ^ s[x + 20] ^ s[x + 30] ^ s[x + 40];
      for (let x = 0; x < 10; x += 2) {
        const idx1 = (x + 8) % 10;
        const idx0 = (x + 2) % 10;
        const B0 = B[idx0];
        const B1 = B[idx0 + 1];
        const Th = rotlH(B0, B1, 1) ^ B[idx1];
        const Tl = rotlL(B0, B1, 1) ^ B[idx1 + 1];
        for (let y = 0; y < 50; y += 10) {
          var _c2, _c3;
          s[_c2 = x + y] = s[_c2] ^ Th;
          s[_c3 = x + y + 1] = s[_c3] ^ Tl;
        }
      }
      let curH = s[2];
      let curL = s[3];
      for (let t = 0; t < 24; t++) {
        const shift = SHA3_ROTL[t];
        const Th = rotlH(curH, curL, shift);
        const Tl = rotlL(curH, curL, shift);
        const PI = SHA3_PI[t];
        curH = s[PI];
        curL = s[PI + 1];
        s[PI] = Th;
        s[PI + 1] = Tl;
      }
      for (let y = 0; y < 50; y += 10) {
        var _c4, _c5, _c6, _c7, _c8, _c9, _c0, _c1, _c10;
        const b0 = s[y],
          b1 = s[y + 1],
          b2 = s[y + 2],
          b3 = s[y + 3];
        s[y] = s[y] ^ ~s[y + 2] & s[y + 4];
        s[_c4 = y + 1] = s[_c4] ^ ~s[y + 3] & s[y + 5];
        s[_c5 = y + 2] = s[_c5] ^ ~s[y + 4] & s[y + 6];
        s[_c6 = y + 3] = s[_c6] ^ ~s[y + 5] & s[y + 7];
        s[_c7 = y + 4] = s[_c7] ^ ~s[y + 6] & s[y + 8];
        s[_c8 = y + 5] = s[_c8] ^ ~s[y + 7] & s[y + 9];
        s[_c9 = y + 6] = s[_c9] ^ ~s[y + 8] & b0;
        s[_c0 = y + 7] = s[_c0] ^ ~s[y + 9] & b1;
        s[_c1 = y + 8] = s[_c1] ^ ~b0 & b2;
        s[_c10 = y + 9] = s[_c10] ^ ~b1 & b3;
      }
      s[0] = s[0] ^ SHA3_IOTA_H[round];
      s[1] = s[1] ^ SHA3_IOTA_L[round];
    }
    clean3(B);
  }
  var Keccak = class _Keccak {
    // NOTE: we accept arguments in bytes instead of bits here.
    constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
      __publicField(this, "state");
      __publicField(this, "pos", 0);
      __publicField(this, "posOut", 0);
      __publicField(this, "finished", false);
      __publicField(this, "state32");
      __publicField(this, "destroyed", false);
      __publicField(this, "blockLen");
      __publicField(this, "suffix");
      __publicField(this, "outputLen");
      __publicField(this, "canXOF");
      __publicField(this, "enableXOF", false);
      __publicField(this, "rounds");
      anumber3(blockLen, "blockLen");
      anumber3(suffix, "suffix");
      anumber3(rounds, "rounds");
      abool2(enableXOF, "enableXOF");
      this.blockLen = blockLen;
      this.suffix = suffix;
      this.outputLen = outputLen;
      this.enableXOF = enableXOF;
      this.canXOF = enableXOF;
      this.rounds = rounds;
      anumber3(outputLen, "outputLen");
      if (!(0 < blockLen && blockLen < 200)) throw new Error('"blockLen" must be 1..199');
      this.state = new Uint8Array(200);
      this.state32 = u32(this.state);
    }
    clone() {
      return this._cloneInto();
    }
    keccak() {
      swap32IfBE(this.state32);
      keccakP(this.state32, this.rounds);
      swap32IfBE(this.state32);
      this.posOut = 0;
      this.pos = 0;
    }
    update(data) {
      aexists3(this);
      abytes5(data);
      const {
        blockLen,
        state,
        state32
      } = this;
      const len = data.length;
      const canUseU32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
      const blockLen32 = blockLen / 4;
      const data32 = canUseU32 && len >= blockLen ? u32(data) : void 0;
      for (let pos = 0; pos < len;) {
        if (data32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
          for (let i = 0, o = pos / 4; i < blockLen32; i++) state32[i] = state32[i] ^ data32[o + i];
          pos += blockLen;
          this.pos = blockLen;
          this.keccak();
          continue;
        }
        const take = Math.min(blockLen - this.pos, len - pos);
        for (let i = 0; i < take; i++) {
          var _c11;
          state[_c11 = this.pos++] = state[_c11] ^ data[pos++];
        }
        if (this.pos === blockLen) this.keccak();
      }
      return this;
    }
    finish() {
      var _c12;
      if (this.finished) return;
      this.finished = true;
      const {
        state,
        suffix,
        pos,
        blockLen
      } = this;
      state[pos] = state[pos] ^ suffix;
      if ((suffix & 128) !== 0 && pos === blockLen - 1) this.keccak();
      state[_c12 = blockLen - 1] = state[_c12] ^ 128;
      this.keccak();
    }
    writeInto(out) {
      aexists3(this, false);
      abytes5(out);
      this.finish();
      const bufferOut = this.state;
      const {
        blockLen
      } = this;
      for (let pos = 0, len = out.length; pos < len;) {
        if (this.posOut >= blockLen) this.keccak();
        const take = Math.min(blockLen - this.posOut, len - pos);
        out.set(bufferOut.subarray(this.posOut, this.posOut + take), pos);
        this.posOut += take;
        pos += take;
      }
      return out;
    }
    xofInto(out) {
      if (!this.enableXOF) throw new Error("XOF is not enabled");
      return this.writeInto(out);
    }
    xof(bytes) {
      anumber3(bytes);
      return this.xofInto(new Uint8Array(bytes));
    }
    digestInto(out) {
      aoutput3(out, this);
      if (this.finished) throw new Error("digest() was already called");
      this.writeInto(out.length === this.outputLen ? out : out.subarray(0, this.outputLen));
      this.destroy();
    }
    digest() {
      const out = new Uint8Array(this.outputLen);
      this.digestInto(out);
      return out;
    }
    destroy() {
      this.destroyed = true;
      clean3(this.state);
    }
    _cloneInto(to) {
      const {
        blockLen,
        suffix,
        outputLen,
        rounds,
        enableXOF
      } = this;
      to || (to = new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds));
      to.blockLen = blockLen;
      to.state32.set(this.state32);
      to.pos = this.pos;
      to.posOut = this.posOut;
      to.finished = this.finished;
      to.rounds = rounds;
      to.suffix = suffix;
      to.outputLen = outputLen;
      to.enableXOF = enableXOF;
      to.canXOF = this.canXOF;
      to.destroyed = this.destroyed;
      return to;
    }
  };
  var genShake = (suffix, blockLen, outputLen, info = {}) => createHasher4((opts = {}) => {
    opts = checkOpts({}, opts);
    return new Keccak(blockLen, suffix, opts.dkLen === void 0 ? outputLen : opts.dkLen, true);
  }, info);
  var shake128 = /* @__PURE__ */genShake(31, 168, 16, /* @__PURE__ */oidNist2(11));
  var shake256 = /* @__PURE__ */genShake(31, 136, 32, /* @__PURE__ */oidNist2(12));

  // ../../node_modules/@noble/post-quantum/utils.js
  var abytesDoc = abytes5;
  var randomBytes5 = randomBytes4;
  function aarray2(item, title, inner = () => {}) {
    if (!Array.isArray(item)) throw new TypeError(`"${title}" expected array, got type=${typeof item}`);
    for (let i = 0; i < item.length; i++) inner(item[i], `${title}[${i}]`);
    return item;
  }
  function aobject3(value, title = "object") {
    if (value === null || typeof value !== "object" || Array.isArray(value)) throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
    return value;
  }
  function equalBytes2(a, b) {
    a = abytes5(a);
    b = abytes5(b);
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff = diff | a[i] ^ b[i];
    return diff === 0;
  }
  function validateOpts2(opts) {
    if (isBytes5(opts)) throw new TypeError('"opts" expected object, got Uint8Array');
    aobject3(opts, "opts");
    const proto = Object.getPrototypeOf(opts);
    if (proto !== null && proto !== Object.prototype) throw new TypeError('"opts" expected a plain object');
  }
  var VER_OPT_KEYS = /* @__PURE__ */Object.freeze(["context"]);
  var SIG_OPT_KEYS = /* @__PURE__ */Object.freeze(["context", "extraEntropy"]);
  function checkOptKeys(opts, allowed) {
    validateOpts2(opts);
    const normalized = Object.assign(/* @__PURE__ */Object.create(null), opts);
    for (const [k, v] of Object.entries(normalized)) {
      if (v === void 0) continue;
      if (!allowed.includes(k)) throw new TypeError('unexpected option "' + String(k) + '"; expected one of: ' + allowed.join(", "));
    }
    return Object.freeze(normalized);
  }
  function validateVerOpts(opts, allowed = VER_OPT_KEYS) {
    const normalized = checkOptKeys(opts, allowed);
    if (normalized.context !== void 0) abytes5(normalized.context, void 0, "opts.context");
    return normalized;
  }
  function validateSigOpts(opts, allowed = SIG_OPT_KEYS) {
    const normalized = checkOptKeys(opts, allowed);
    if (normalized.context !== void 0) abytes5(normalized.context, void 0, "opts.context");
    if (normalized.extraEntropy !== false && normalized.extraEntropy !== void 0) abytes5(normalized.extraEntropy, void 0, "opts.extraEntropy");
    return normalized;
  }
  function splitCoder(label, ...lengths) {
    const getLength = c => typeof c === "number" ? c : c.bytesLen;
    const bytesLen = lengths.reduce((sum, a) => sum + getLength(a), 0);
    return {
      bytesLen,
      encode: bufs => {
        const res = new Uint8Array(bytesLen);
        for (let i = 0, pos = 0; i < lengths.length; i++) {
          const c = lengths[i];
          const l = getLength(c);
          const b = typeof c === "number" ? bufs[i] : c.encode(bufs[i]);
          abytes5(b, l, label);
          res.set(b, pos);
          if (typeof c !== "number") b.fill(0);
          pos += l;
        }
        return res;
      },
      decode: buf => {
        abytes5(buf, bytesLen, label);
        const res = [];
        for (const c of lengths) {
          const l = getLength(c);
          const b = buf.subarray(0, l);
          res.push(typeof c === "number" ? b : c.decode(b));
          buf = buf.subarray(l);
        }
        return res;
      }
    };
  }
  function vecCoder(c, vecLen) {
    const coder = c;
    const bytesLen = vecLen * coder.bytesLen;
    return {
      bytesLen,
      encode: u => {
        const uArr = aarray2(u, "u");
        if (uArr.length !== vecLen) throw new RangeError(`vecCoder.encode: wrong length=${uArr.length}. Expected: ${vecLen}`);
        const res = new Uint8Array(bytesLen);
        for (let i = 0, pos = 0; i < uArr.length; i++) {
          const b = coder.encode(uArr[i]);
          res.set(b, pos);
          b.fill(0);
          pos += b.length;
        }
        return res;
      },
      decode: a => {
        abytes5(a, bytesLen);
        const r = [];
        for (let i = 0; i < a.length; i += coder.bytesLen) r.push(coder.decode(a.subarray(i, i + coder.bytesLen)));
        return r;
      }
    };
  }
  function cleanBytes(...list) {
    for (const t of list) {
      if (Array.isArray(t)) for (const b of t) b.fill(0);else t.fill(0);
    }
  }
  function getMask(bits) {
    anumber3(bits, "bits");
    if (bits > 32) throw new RangeError('"bits" expected <= 32, got ' + bits);
    return bits === 32 ? 4294967295 : ~(-1 << bits) >>> 0;
  }
  var EMPTY = /* @__PURE__ */Uint8Array.of();
  function getMessage(msg, ctx = EMPTY) {
    abytes5(msg, void 0, "msg");
    abytes5(ctx, void 0, "ctx");
    if (ctx.length > 255) throw new RangeError("context should be 255 bytes or less");
    return concatBytes4(new Uint8Array([0, ctx.length]), ctx, msg);
  }
  var oidNistP = /* @__PURE__ */Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2]);
  var XOF_OID_OUTPUT_LEN = /* @__PURE__ */(() => ({
    "060960864801650304020b": 32,
    // id-shake128, SHAKE128(M, 256)
    "060960864801650304020c": 64
    // id-shake256, SHAKE256(M, 512)
  }))();
  function checkHash(hash, requiredStrength = 0) {
    if (typeof hash !== "function" || typeof hash.create !== "function") throw new TypeError('"hash" expected hash function, got type=' + typeof hash);
    ahash(hash);
    anumber3(requiredStrength, "requiredStrength");
    const oid = hash.oid;
    abytes5(oid, void 0, "hash.oid");
    if (!equalBytes2(oid.subarray(0, 10), oidNistP)) throw new Error('"hash.oid" is invalid: expected NIST hash');
    const xofLen = XOF_OID_OUTPUT_LEN[bytesToHex5(oid)];
    if (xofLen !== void 0 && hash.outputLen !== xofLen) {
      throw new Error("Pre-hash XOF output length must be " + xofLen + " bytes for this OID, got: " + hash.outputLen);
    }
    const collisionResistance = hash.outputLen * 8 / 2;
    if (requiredStrength > collisionResistance) {
      throw new Error("Pre-hash security strength too low: " + collisionResistance + ", required: " + requiredStrength);
    }
  }
  function getMessagePrehash(hash, msg, ctx = EMPTY) {
    checkHash(hash);
    abytes5(msg, void 0, "msg");
    abytes5(ctx, void 0, "ctx");
    if (ctx.length > 255) throw new RangeError("context should be 255 bytes or less");
    const hashed = hash(msg);
    return concatBytes4(new Uint8Array([1, ctx.length]), ctx, hash.oid, hashed);
  }

  // ../../node_modules/@noble/post-quantum/_crystals.js
  var genCrystals = opts => {
    const {
      newPoly: newPoly2,
      N: N3,
      Q: Q2,
      F: F2,
      ROOT_OF_UNITY: ROOT_OF_UNITY2,
      brvBits,
      isKyber
    } = opts;
    const mod2 = (a, modulo = Q2) => {
      const result = a % modulo | 0;
      return (result >= 0 ? result | 0 : modulo + result | 0) | 0;
    };
    const smod = (a, modulo = Q2) => {
      const r = mod2(a, modulo) | 0;
      return (r > modulo >> 1 ? r - modulo | 0 : r) | 0;
    };
    function getZettas() {
      const out = newPoly2(N3);
      for (let i = 0; i < N3; i++) {
        const b = reverseBits(i, brvBits);
        const p = BigInt(ROOT_OF_UNITY2) ** BigInt(b) % BigInt(Q2);
        out[i] = Number(p) | 0;
      }
      return out;
    }
    const nttZetas = getZettas();
    const inv = _a2 => {
      throw new Error("not implemented");
    };
    const field = isKyber ? {
      add: (a, b) => {
        const r = a + b | 0;
        return r >= Q2 ? r - Q2 | 0 : r;
      },
      sub: (a, b) => {
        const r = a - b | 0;
        return r < 0 ? r + Q2 | 0 : r;
      },
      mul: (a, b) => mod2((a | 0) * (b | 0)) | 0,
      inv
    } : {
      add: (a, b) => mod2((a | 0) + (b | 0)) | 0,
      sub: (a, b) => mod2((a | 0) - (b | 0)) | 0,
      mul: (a, b) => mod2((a | 0) * (b | 0)) | 0,
      inv
    };
    const nttOpts = {
      N: N3,
      roots: nttZetas,
      invertButterflies: true,
      skipStages: isKyber ? 1 : 0,
      brp: false
    };
    const dif = FFTCore(field, {
      dit: false,
      ...nttOpts
    });
    const dit = FFTCore(field, {
      dit: true,
      ...nttOpts
    });
    const NTT = {
      encode: r => {
        return dif(r);
      },
      decode: r => {
        dit(r);
        for (let i = 0; i < r.length; i++) r[i] = mod2(F2 * r[i]);
        return r;
      }
    };
    const bitsCoder = (d, c) => {
      for (let i = 0, bufLen = 0; i < N3; i++) {
        bufLen += d;
        if (bufLen > 32) getMask(bufLen);
        bufLen %= 8;
      }
      const mask = getMask(d);
      const bytesLen = d * (N3 / 8);
      return {
        bytesLen,
        encode: poly_ => {
          const poly = poly_;
          const r = new Uint8Array(bytesLen);
          for (let i = 0, buf = 0, bufLen = 0, pos = 0; i < poly.length; i++) {
            buf = buf | (c.encode(poly[i]) & mask) << bufLen;
            bufLen += d;
            for (; bufLen >= 8; bufLen -= 8, buf = buf >> 8) r[pos++] = buf & 255;
          }
          return r;
        },
        decode: bytes => {
          const r = newPoly2(N3);
          for (let i = 0, buf = 0, bufLen = 0, pos = 0; i < bytes.length; i++) {
            buf = buf | bytes[i] << bufLen;
            bufLen += 8;
            for (; bufLen >= d; bufLen -= d, buf = buf >> d) r[pos++] = c.decode(buf & mask);
          }
          return r;
        }
      };
    };
    return {
      mod: mod2,
      smod,
      nttZetas,
      NTT: {
        encode: r => NTT.encode(r),
        decode: r => NTT.decode(r)
      },
      bitsCoder
    };
  };
  var createXofShake = shake => (seed, blockLen) => {
    if (!blockLen) blockLen = shake.blockLen;
    const _seed = new Uint8Array(seed.length + 2);
    _seed.set(seed);
    const seedLen = seed.length;
    const buf = new Uint8Array(blockLen);
    let h2 = shake.create({});
    let calls = 0;
    let xofs = 0;
    return {
      stats: () => ({
        calls,
        xofs
      }),
      get: (x, y) => {
        _seed[seedLen + 0] = x;
        _seed[seedLen + 1] = y;
        h2.destroy();
        h2 = shake.create({}).update(_seed);
        calls++;
        return () => {
          xofs++;
          return h2.xofInto(buf);
        };
      },
      clean: () => {
        h2.destroy();
        cleanBytes(buf, _seed);
      }
    };
  };
  var XOF128 = /* @__PURE__ */createXofShake(shake128);
  var XOF256 = /* @__PURE__ */createXofShake(shake256);

  // ../../node_modules/@noble/post-quantum/ml-dsa.js
  var INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */Object.freeze(["extraEntropy", "externalMu"]);
  var INTERNAL_VER_OPT_KEYS = /* @__PURE__ */Object.freeze(["externalMu"]);
  function validateInternalOpts(opts, allowed) {
    const normalized = checkOptKeys(opts, allowed);
    if (normalized.externalMu !== void 0) abool3(normalized.externalMu, "opts.externalMu");
    return normalized;
  }
  var N2 = 256;
  var Q = 8380417;
  var ROOT_OF_UNITY = 1753;
  var F = 8347681;
  var D = 13;
  var GAMMA2_1 = Math.floor((Q - 1) / 88) | 0;
  var GAMMA2_2 = Math.floor((Q - 1) / 32) | 0;
  var PARAMS = /* @__PURE__ */(() => Object.freeze({
    2: Object.freeze({
      K: 4,
      L: 4,
      D,
      GAMMA1: 2 ** 17,
      GAMMA2: GAMMA2_1,
      TAU: 39,
      ETA: 2,
      OMEGA: 80
    }),
    3: Object.freeze({
      K: 6,
      L: 5,
      D,
      GAMMA1: 2 ** 19,
      GAMMA2: GAMMA2_2,
      TAU: 49,
      ETA: 4,
      OMEGA: 55
    }),
    5: Object.freeze({
      K: 8,
      L: 7,
      D,
      GAMMA1: 2 ** 19,
      GAMMA2: GAMMA2_2,
      TAU: 60,
      ETA: 2,
      OMEGA: 75
    })
  }))();
  var newPoly = n => new Int32Array(n);
  var crystals = /* @__PURE__ */genCrystals({
    N: N2,
    Q,
    F,
    ROOT_OF_UNITY,
    newPoly,
    isKyber: false,
    brvBits: 8
  });
  var id = n => n;
  var polyCoder = (d, compress = id, verify3 = id) => crystals.bitsCoder(d, {
    encode: i => compress(verify3(i)),
    decode: i => verify3(compress(i))
  });
  var polyAdd = (a_, b_) => {
    const a = a_;
    const b = b_;
    for (let i = 0; i < a.length; i++) a[i] = crystals.mod(a[i] + b[i]);
    return a;
  };
  var polySub = (a_, b_) => {
    const a = a_;
    const b = b_;
    for (let i = 0; i < a.length; i++) a[i] = crystals.mod(a[i] - b[i]);
    return a;
  };
  var polyShiftl = p_ => {
    const p = p_;
    for (let i = 0; i < N2; i++) p[i] = p[i] << D;
    return p;
  };
  var polyChknorm = (p_, B2) => {
    const p = p_;
    for (let i = 0; i < N2; i++) if (Math.abs(crystals.smod(p[i])) >= B2) return true;
    return false;
  };
  var MultiplyNTTs = (a_, b_) => {
    const a = a_;
    const b = b_;
    const c = newPoly(N2);
    for (let i = 0; i < a.length; i++) c[i] = crystals.mod(a[i] * b[i]);
    return c;
  };
  function RejNTTPoly(xof_) {
    const xof = xof_;
    const r = newPoly(N2);
    for (let j = 0; j < N2;) {
      const b = xof();
      if (b.length % 3) throw new Error("RejNTTPoly: unaligned block");
      for (let i = 0; j < N2 && i <= b.length - 3; i += 3) {
        const t = (b[i + 0] | b[i + 1] << 8 | b[i + 2] << 16) & 8388607;
        if (t < Q) r[j++] = t;
      }
    }
    return r;
  }
  function getDilithium(opts_) {
    const opts = opts_;
    const {
      K,
      L: L4,
      GAMMA1,
      GAMMA2,
      TAU,
      ETA,
      OMEGA
    } = opts;
    const {
      CRH_BYTES,
      TR_BYTES,
      C_TILDE_BYTES,
      XOF128: XOF1282,
      XOF256: XOF2562,
      securityLevel
    } = opts;
    if (![2, 4].includes(ETA)) throw new Error("Wrong ETA");
    if (![1 << 17, 1 << 19].includes(GAMMA1)) throw new Error("Wrong GAMMA1");
    if (![GAMMA2_1, GAMMA2_2].includes(GAMMA2)) throw new Error("Wrong GAMMA2");
    const BETA = TAU * ETA;
    const decompose = r => {
      const rPlus = crystals.mod(r);
      const r0 = crystals.smod(rPlus, 2 * GAMMA2) | 0;
      if (rPlus - r0 === Q - 1) return {
        r1: 0 | 0,
        r0: r0 - 1 | 0
      };
      const r1 = Math.floor((rPlus - r0) / (2 * GAMMA2)) | 0;
      return {
        r1,
        r0
      };
    };
    const HighBits = r => decompose(r).r1;
    const LowBits = r => decompose(r).r0;
    const MakeHint = (z, r) => {
      const res0 = z <= GAMMA2 || z > Q - GAMMA2 || z === Q - GAMMA2 && r === 0 ? 0 : 1;
      return res0;
    };
    const HINT_M = Math.floor((Q - 1) / (2 * GAMMA2));
    const UseHint = (h2, r) => {
      const {
        r1,
        r0
      } = decompose(r);
      if (h2 === 1) return r0 > 0 ? crystals.mod(r1 + 1, HINT_M) | 0 : crystals.mod(r1 - 1, HINT_M) | 0;
      return r1 | 0;
    };
    const Power2Round = r => {
      const rPlus = crystals.mod(r);
      const r0 = crystals.smod(rPlus, 2 ** D) | 0;
      return {
        r1: Math.floor((rPlus - r0) / 2 ** D) | 0,
        r0
      };
    };
    const hintCoder = {
      bytesLen: OMEGA + K,
      encode: h_ => {
        const h2 = h_;
        if (h2 === false) throw new Error("hint.encode: hint is false");
        const res = new Uint8Array(OMEGA + K);
        for (let i = 0, k = 0; i < K; i++) {
          for (let j = 0; j < N2; j++) if (h2[i][j] !== 0) res[k++] = j;
          res[OMEGA + i] = k;
        }
        return res;
      },
      decode: buf => {
        const h2 = [];
        let k = 0;
        for (let i = 0; i < K; i++) {
          const hi = newPoly(N2);
          if (buf[OMEGA + i] < k || buf[OMEGA + i] > OMEGA) return false;
          for (let j = k; j < buf[OMEGA + i]; j++) {
            if (j > k && buf[j] <= buf[j - 1]) return false;
            hi[buf[j]] = 1;
          }
          k = buf[OMEGA + i];
          h2.push(hi);
        }
        for (let j = k; j < OMEGA; j++) if (buf[j] !== 0) return false;
        return h2;
      }
    };
    const ETACoder = polyCoder(ETA === 2 ? 3 : 4, i => ETA - i, i => {
      if (!(-ETA <= i && i <= ETA)) throw new Error(`malformed key s1/s3 ${i} outside of ETA range [${-ETA}, ${ETA}]`);
      return i;
    });
    const T0Coder = polyCoder(13, i => (1 << D - 1) - i);
    const T1Coder = polyCoder(10);
    const ZCoder = polyCoder(GAMMA1 === 1 << 17 ? 18 : 20, i => crystals.smod(GAMMA1 - i));
    const W1Coder = polyCoder(GAMMA2 === GAMMA2_1 ? 6 : 4);
    const W1Vec = vecCoder(W1Coder, K);
    const publicCoder = splitCoder("publicKey", 32, vecCoder(T1Coder, K));
    const secretCoder = splitCoder("secretKey", 32, 32, TR_BYTES, vecCoder(ETACoder, L4), vecCoder(ETACoder, K), vecCoder(T0Coder, K));
    const sigCoder = splitCoder("signature", C_TILDE_BYTES, vecCoder(ZCoder, L4), hintCoder);
    const CoefFromHalfByte = ETA === 2 ? n => n < 15 ? 2 - n % 5 : false : n => n < 9 ? 4 - n : false;
    function RejBoundedPoly(xof_) {
      const xof = xof_;
      const r = newPoly(N2);
      for (let j = 0; j < N2;) {
        const b = xof();
        for (let i = 0; j < N2 && i < b.length; i += 1) {
          const d1 = CoefFromHalfByte(b[i] & 15);
          const d2 = CoefFromHalfByte(b[i] >> 4 & 15);
          if (d1 !== false) r[j++] = d1;
          if (j < N2 && d2 !== false) r[j++] = d2;
        }
      }
      return r;
    }
    const SampleInBall = seed => {
      const pre = newPoly(N2);
      const s = shake256.create({}).update(seed);
      const buf = new Uint8Array(shake256.blockLen);
      s.xofInto(buf);
      const masks = buf.slice(0, 8);
      for (let i = N2 - TAU, pos = 8, maskPos = 0, maskBit = 0; i < N2; i++) {
        let b = i + 1;
        for (; b > i;) {
          b = buf[pos++];
          if (pos < shake256.blockLen) continue;
          s.xofInto(buf);
          pos = 0;
        }
        pre[i] = pre[b];
        pre[b] = 1 - ((masks[maskPos] >> maskBit++ & 1) << 1);
        if (maskBit >= 8) {
          maskPos++;
          maskBit = 0;
        }
      }
      return pre;
    };
    const polyPowerRound = p_ => {
      const p = p_;
      const res0 = newPoly(N2);
      const res1 = newPoly(N2);
      for (let i = 0; i < p.length; i++) {
        const {
          r0,
          r1
        } = Power2Round(p[i]);
        res0[i] = r0;
        res1[i] = r1;
      }
      return {
        r0: res0,
        r1: res1
      };
    };
    const polyUseHint = (u_, h_) => {
      const u = u_;
      const h2 = h_;
      for (let i = 0; i < N2; i++) u[i] = UseHint(h2[i], u[i]);
      return u;
    };
    const polyMakeHint = (a_, b_) => {
      const a = a_;
      const b = b_;
      const v = newPoly(N2);
      let cnt = 0;
      for (let i = 0; i < N2; i++) {
        const h2 = MakeHint(a[i], b[i]);
        v[i] = h2;
        cnt += h2;
      }
      return {
        v,
        cnt
      };
    };
    const signRandBytes = 32;
    const seedCoder = splitCoder("seed", 32, 64, 32);
    const internal = Object.freeze({
      info: Object.freeze({
        type: "internal-ml-dsa"
      }),
      lengths: Object.freeze({
        secretKey: secretCoder.bytesLen,
        publicKey: publicCoder.bytesLen,
        seed: 32,
        signature: sigCoder.bytesLen,
        signRand: signRandBytes
      }),
      keygen: seed => {
        const seedDst = new Uint8Array(32 + 2);
        const randSeed = seed === void 0;
        if (randSeed) seed = randomBytes5(32);
        abytesDoc(seed, 32, "seed");
        seedDst.set(seed);
        if (randSeed) cleanBytes(seed);
        seedDst[32] = K;
        seedDst[33] = L4;
        const [rho, rhoPrime, K_] = seedCoder.decode(shake256(seedDst, {
          dkLen: seedCoder.bytesLen
        }));
        const xofPrime = XOF2562(rhoPrime);
        const s1 = [];
        for (let i = 0; i < L4; i++) s1.push(RejBoundedPoly(xofPrime.get(i & 255, i >> 8 & 255)));
        const s2 = [];
        for (let i = L4; i < L4 + K; i++) s2.push(RejBoundedPoly(xofPrime.get(i & 255, i >> 8 & 255)));
        const s1Hat = s1.map(i => crystals.NTT.encode(i.slice()));
        const t0 = [];
        const t1 = [];
        const xof = XOF1282(rho);
        const t = newPoly(N2);
        for (let i = 0; i < K; i++) {
          cleanBytes(t);
          for (let j = 0; j < L4; j++) {
            const aij = RejNTTPoly(xof.get(j, i));
            polyAdd(t, MultiplyNTTs(aij, s1Hat[j]));
          }
          crystals.NTT.decode(t);
          const {
            r0,
            r1
          } = polyPowerRound(polyAdd(t, s2[i]));
          t0.push(r0);
          t1.push(r1);
        }
        const publicKey = publicCoder.encode([rho, t1]);
        const tr = shake256(publicKey, {
          dkLen: TR_BYTES
        });
        const secretKey = secretCoder.encode([rho, K_, tr, s1, s2, t0]);
        xof.clean();
        xofPrime.clean();
        cleanBytes(rho, rhoPrime, K_, s1, s2, s1Hat, t, t0, t1, tr, seedDst);
        return {
          publicKey,
          secretKey
        };
      },
      getPublicKey: secretKey => {
        const [rho, _K, _tr, s1, s2, _t0] = secretCoder.decode(secretKey);
        const xof = XOF1282(rho);
        const s1Hat = s1.map(p => crystals.NTT.encode(p.slice()));
        const t1 = [];
        const tmp = newPoly(N2);
        for (let i = 0; i < K; i++) {
          tmp.fill(0);
          for (let j = 0; j < L4; j++) {
            const aij = RejNTTPoly(xof.get(j, i));
            polyAdd(tmp, MultiplyNTTs(aij, s1Hat[j]));
          }
          crystals.NTT.decode(tmp);
          polyAdd(tmp, s2[i]);
          const {
            r1
          } = polyPowerRound(tmp);
          t1.push(r1);
        }
        xof.clean();
        cleanBytes(tmp, s1Hat, _t0, s1, s2);
        return publicCoder.encode([rho, t1]);
      },
      // NOTE: random is optional.
      sign: (msg, secretKey, opts2 = {}) => {
        opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS);
        opts2 = validateInternalOpts(opts2, INTERNAL_SIG_OPT_KEYS);
        const {
          extraEntropy: random,
          externalMu = false
        } = opts2;
        if (externalMu) abytesDoc(msg, CRH_BYTES, "mu");
        const ownRnd = random === false || random === void 0;
        const rnd = random === false ? new Uint8Array(32) : random === void 0 ? randomBytes5(signRandBytes) : random;
        abytesDoc(rnd, 32, "extraEntropy");
        const decoded = (() => {
          try {
            return secretCoder.decode(secretKey);
          } catch (error) {
            if (ownRnd) cleanBytes(rnd);
            throw error;
          }
        })();
        const [rho, _K, tr, s1, s2, t0] = decoded;
        const A = [];
        const xof = XOF1282(rho);
        for (let i = 0; i < K; i++) {
          const pv = [];
          for (let j = 0; j < L4; j++) pv.push(RejNTTPoly(xof.get(j, i)));
          A.push(pv);
        }
        xof.clean();
        for (let i = 0; i < L4; i++) crystals.NTT.encode(s1[i]);
        for (let i = 0; i < K; i++) {
          crystals.NTT.encode(s2[i]);
          crystals.NTT.encode(t0[i]);
        }
        const mu = externalMu ? msg :
        // 6: µ ← H(tr||M, 512)
        //    ▷ Compute message representative µ
        shake256.create({
          dkLen: CRH_BYTES
        }).update(tr).update(msg).digest();
        const rhoprime = shake256.create({
          dkLen: CRH_BYTES
        }).update(_K).update(rnd).update(mu).digest();
        if (ownRnd) cleanBytes(rnd);
        abytesDoc(rhoprime, CRH_BYTES);
        const x256 = XOF2562(rhoprime, ZCoder.bytesLen);
        main_loop: for (let kappa = 0;;) {
          const y = [];
          for (let i = 0; i < L4; i++, kappa++) y.push(ZCoder.decode(x256.get(kappa & 255, kappa >> 8)()));
          const z = y.map(i => crystals.NTT.encode(i.slice()));
          const w = [];
          for (let i = 0; i < K; i++) {
            const wi = newPoly(N2);
            for (let j = 0; j < L4; j++) polyAdd(wi, MultiplyNTTs(A[i][j], z[j]));
            crystals.NTT.decode(wi);
            w.push(wi);
          }
          const w1 = w.map(j => j.map(HighBits));
          const cTilde = shake256.create({
            dkLen: C_TILDE_BYTES
          }).update(mu).update(W1Vec.encode(w1)).digest();
          const cHat = crystals.NTT.encode(SampleInBall(cTilde));
          const cs1 = s1.map(i => MultiplyNTTs(i, cHat));
          for (let i = 0; i < L4; i++) {
            polyAdd(crystals.NTT.decode(cs1[i]), y[i]);
            if (polyChknorm(cs1[i], GAMMA1 - BETA)) {
              cleanBytes(cTilde, cs1, cHat, w1, w, z, y);
              continue main_loop;
            }
          }
          let cnt = 0;
          const h2 = [];
          for (let i = 0; i < K; i++) {
            const cs2 = crystals.NTT.decode(MultiplyNTTs(s2[i], cHat));
            const r0 = polySub(w[i], cs2).map(LowBits);
            if (polyChknorm(r0, GAMMA2 - BETA)) {
              cleanBytes(cTilde, cs1, cHat, w1, w, z, y, h2, cs2, r0);
              continue main_loop;
            }
            const ct0 = crystals.NTT.decode(MultiplyNTTs(t0[i], cHat));
            if (polyChknorm(ct0, GAMMA2)) {
              cleanBytes(cTilde, cs1, cHat, w1, w, z, y, h2, cs2, r0, ct0);
              continue main_loop;
            }
            polyAdd(r0, ct0);
            const hint = polyMakeHint(r0, w1[i]);
            h2.push(hint.v);
            cnt += hint.cnt;
          }
          if (cnt > OMEGA) {
            cleanBytes(cTilde, cs1, cHat, w1, w, z, y, h2);
            continue;
          }
          x256.clean();
          const res = sigCoder.encode([cTilde, cs1, h2]);
          cleanBytes(cTilde, cs1, h2, cHat, w1, w, z, y, rhoprime, s1, s2, t0, ...A);
          if (!externalMu) cleanBytes(mu);
          return res;
        }
        throw new Error("Unreachable code path reached, report this error");
      },
      verify: (sig, msg, publicKey, opts2 = {}) => {
        opts2 = validateInternalOpts(opts2, INTERNAL_VER_OPT_KEYS);
        const {
          externalMu = false
        } = opts2;
        if (externalMu) abytesDoc(msg, CRH_BYTES, "mu");
        const [rho, t1] = publicCoder.decode(publicKey);
        const tr = shake256(publicKey, {
          dkLen: TR_BYTES
        });
        if (sig.length !== sigCoder.bytesLen) return false;
        const [cTilde, z, h2] = sigCoder.decode(sig);
        if (h2 === false) return false;
        for (let i = 0; i < L4; i++) if (polyChknorm(z[i], GAMMA1 - BETA)) return false;
        const mu = externalMu ? msg :
        // 7: µ ← H(tr||M, 512)
        shake256.create({
          dkLen: CRH_BYTES
        }).update(tr).update(msg).digest();
        const c = crystals.NTT.encode(SampleInBall(cTilde));
        const zNtt = z.map(i => i.slice());
        for (let i = 0; i < L4; i++) crystals.NTT.encode(zNtt[i]);
        const wTick1 = [];
        const xof = XOF1282(rho);
        for (let i = 0; i < K; i++) {
          const ct12d = MultiplyNTTs(crystals.NTT.encode(polyShiftl(t1[i])), c);
          const Az = newPoly(N2);
          for (let j = 0; j < L4; j++) {
            const aij = RejNTTPoly(xof.get(j, i));
            polyAdd(Az, MultiplyNTTs(aij, zNtt[j]));
          }
          const wApprox = crystals.NTT.decode(polySub(Az, ct12d));
          wTick1.push(polyUseHint(wApprox, h2[i]));
        }
        xof.clean();
        const c2 = shake256.create({
          dkLen: C_TILDE_BYTES
        }).update(mu).update(W1Vec.encode(wTick1)).digest();
        for (const t of h2) {
          const sum = t.reduce((acc2, i) => acc2 + i, 0);
          if (!(sum <= OMEGA)) return false;
        }
        for (const t of z) if (polyChknorm(t, GAMMA1 - BETA)) return false;
        return equalBytes2(cTilde, c2);
      }
    });
    return Object.freeze({
      info: Object.freeze({
        type: "ml-dsa"
      }),
      internal,
      securityLevel,
      keygen: internal.keygen,
      lengths: internal.lengths,
      getPublicKey: internal.getPublicKey,
      sign: (msg, secretKey, opts2 = {}) => {
        opts2 = validateSigOpts(opts2);
        const M2 = getMessage(msg, opts2.context);
        const res = internal.sign(M2, secretKey, {
          extraEntropy: opts2.extraEntropy,
          externalMu: false
        });
        cleanBytes(M2);
        return res;
      },
      verify: (sig, msg, publicKey, opts2 = {}) => {
        opts2 = validateVerOpts(opts2);
        abytesDoc(sig, void 0, "signature");
        return internal.verify(sig, getMessage(msg, opts2.context), publicKey, {
          externalMu: false
        });
      },
      prehash: hash => {
        checkHash(hash, securityLevel);
        const rawHash = hash;
        return Object.freeze({
          info: Object.freeze({
            type: "hashml-dsa"
          }),
          securityLevel,
          lengths: internal.lengths,
          keygen: internal.keygen,
          getPublicKey: internal.getPublicKey,
          sign: (msg, secretKey, opts2 = {}) => {
            opts2 = validateSigOpts(opts2);
            const M2 = getMessagePrehash(rawHash, msg, opts2.context);
            const res = internal.sign(M2, secretKey, {
              extraEntropy: opts2.extraEntropy,
              externalMu: false
            });
            cleanBytes(M2);
            return res;
          },
          verify: (sig, msg, publicKey, opts2 = {}) => {
            opts2 = validateVerOpts(opts2);
            abytesDoc(sig, void 0, "signature");
            return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey, {
              externalMu: false
            });
          }
        });
      }
    });
  }
  var ml_dsa65 = /* @__PURE__ */(() => getDilithium({
    ...PARAMS[3],
    CRH_BYTES: 64,
    TR_BYTES: 64,
    C_TILDE_BYTES: 48,
    XOF128,
    XOF256,
    securityLevel: 192
  }))();

  // ../protocol/dist/pqHybrid.js
  var MAX_SAFE_INTEGER = Number.MAX_SAFE_INTEGER;
  var SUITE_HYBRID_SEAL_V1 = 1;
  var SUITE_HYBRID_SIG_ED25519_MLDSA65_V1 = 2;
  var TAG_HYBRID_SEAL_V1 = "flagship/hybrid-seal/v1";
  var TAG_HYBRID_SIG_ED25519_MLDSA65_V1 = "flagship/hybrid-sig/ed25519-mldsa65/v1";
  var TAG_KEY_ID = "flagship/pq-key-id/v1";
  var ENVELOPE_MAX_BODY_LEN = 1048576 + 4096;
  var HYBRID_SEAL_PUBLIC_KEY_LEN = 1216;
  var HYBRID_SEAL_ENC_LEN = 1120;
  var HYBRID_SIG_PUBLIC_KEY_LEN = 1984;
  var HYBRID_SIG_LEN = 3373;
  var HYBRID_SIG_MAX_PAYLOAD_LEN = 1048576;
  var KEY_ID_LEN = 32;
  var ML_KEM_PK_LEN = 1184;
  var ED_PK_LEN = 32;
  var ED_SIG_LEN = 64;
  var SUITE_TAGS = {
    [SUITE_HYBRID_SEAL_V1]: TAG_HYBRID_SEAL_V1,
    [SUITE_HYBRID_SIG_ED25519_MLDSA65_V1]: TAG_HYBRID_SIG_ED25519_MLDSA65_V1
  };
  var PqHybridError = class extends Error {
    constructor(code) {
      super(code);
      __publicField(this, "code");
      this.name = "PqHybridError";
      this.code = code;
    }
  };
  var fail = code => {
    throw new PqHybridError(code);
  };
  var utf8 = s => new TextEncoder().encode(s);
  function concat(...parts) {
    let n = 0;
    for (const p of parts) n += p.length;
    const out = new Uint8Array(n);
    let o = 0;
    for (const p of parts) {
      out.set(p, o);
      o += p.length;
    }
    return out;
  }
  function equalBytes3(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d = d | a[i] ^ b[i];
    return d === 0;
  }
  var u8 = n => Uint8Array.of(n & 255);
  var u16be = n => Uint8Array.of(n >>> 8 & 255, n & 255);
  var u32be = n => Uint8Array.of(n >>> 24 & 255, n >>> 16 & 255, n >>> 8 & 255, n & 255);
  var lp8 = b => concat(u8(b.length), b);
  function validatePurposeTag(tag, allowLegacyPb = false) {
    if (tag.length === 0 || tag.length > 128) return false;
    const parts = tag.split("/");
    const ns = parts[0];
    if (!(ns === "flagship" || allowLegacyPb && ns === "pb")) return false;
    const segments = parts.length - 2;
    if (segments < 1 || segments > 6) return false;
    for (const seg of parts.slice(1, -1)) {
      if (seg.length === 0 || seg.length > 48 || !/^[a-z0-9][a-z0-9-]*$/.test(seg)) return false;
    }
    return /^v[1-9][0-9]{0,3}$/.test(parts[parts.length - 1]);
  }
  var T = {
    purpose: 1,
    suite: 2,
    sender: 3,
    recipient: 4,
    installation: 5,
    generation: 6,
    session: 7,
    policy: 8,
    issued: 9,
    expires: 10,
    bodyLen: 11
  };
  var FIXED_LEN = {
    [T.suite]: 2,
    [T.sender]: 32,
    [T.recipient]: 32,
    [T.installation]: 16,
    [T.generation]: 8,
    [T.session]: 32,
    [T.policy]: 64,
    [T.issued]: 8,
    [T.expires]: 8,
    [T.bodyLen]: 4
  };
  function pqKeyId(suite, publicKey) {
    const d = sha5122(concat(lp8(utf8(TAG_KEY_ID)), u16be(suite), u16be(publicKey.length), publicKey));
    return d.slice(0, KEY_ID_LEN);
  }
  var X25519_PROBE = new Uint8Array(32).fill(90);
  function mlKemModulusOk(ek) {
    for (let i = 0; i < 1152; i += 3) {
      const b0 = ek[i];
      const b1 = ek[i + 1];
      const b2 = ek[i + 2];
      if ((b0 | (b1 & 15) << 8) >= 3329) return false;
      if ((b1 >> 4 | b2 << 4) >= 3329) return false;
    }
    return true;
  }
  function parseHybridSealPublicKey(pk) {
    if (pk.length !== HYBRID_SEAL_PUBLIC_KEY_LEN) fail("bad-public-key");
    if (!mlKemModulusOk(pk.subarray(0, ML_KEM_PK_LEN))) fail("bad-public-key");
    try {
      x25519.getSharedSecret(X25519_PROBE, pk.subarray(ML_KEM_PK_LEN));
    } catch {
      fail("bad-public-key");
    }
    return pk;
  }
  function strictPoint(b) {
    try {
      const p = ed25519.Point.fromBytes(b, false);
      return equalBytes3(p.toBytes(), b) && !p.isSmallOrder() && p.isTorsionFree();
    } catch {
      return false;
    }
  }
  function ed25519VerifyStrict(sig, msg, pk) {
    return sig.length === ED_SIG_LEN && pk.length === ED_PK_LEN && strictPoint(pk) && edVerifyStrict(sig, msg, pk);
  }
  function edVerifyStrict(sig, msg, pk) {
    if (!strictPoint(sig.subarray(0, 32))) return false;
    try {
      return ed25519.verify(sig, msg, pk, {
        zip215: false
      });
    } catch {
      return false;
    }
  }
  function parseHybridSigPublicKey(pk) {
    if (pk.length !== HYBRID_SIG_PUBLIC_KEY_LEN) fail("bad-public-key");
    if (!strictPoint(pk.subarray(0, ED_PK_LEN))) fail("bad-public-key");
    return pk;
  }
  function hybridSigMessage(publicKey, purpose, payload2) {
    if (!validatePurposeTag(purpose)) fail("bad-purpose");
    if (payload2.length > HYBRID_SIG_MAX_PAYLOAD_LEN) fail("payload-too-large");
    return concat(lp8(utf8(TAG_HYBRID_SIG_ED25519_MLDSA65_V1)), u16be(SUITE_HYBRID_SIG_ED25519_MLDSA65_V1), publicKey, lp8(utf8(purpose)), u32be(payload2.length), payload2);
  }
  function hybridVerify(publicKey, purpose, payload2, signature) {
    parseHybridSigPublicKey(publicKey);
    const m = hybridSigMessage(publicKey, purpose, payload2);
    if (signature.length !== HYBRID_SIG_LEN) fail("bad-signature");
    const edOk = edVerifyStrict(signature.subarray(0, ED_SIG_LEN), m, publicKey.subarray(0, ED_PK_LEN));
    let mlOk = false;
    try {
      mlOk = ml_dsa65.verify(signature.subarray(ED_SIG_LEN), m, publicKey.subarray(ED_PK_LEN), {
        context: utf8(TAG_HYBRID_SIG_ED25519_MLDSA65_V1)
      });
    } catch {
      mlOk = false;
    }
    if (!(edOk && mlOk)) fail("bad-signature");
  }

  // ../protocol/dist/assurancePolicy.js
  var MAX_POLICY_GENERATION = 2 ** 31 - 1;
  var GENESIS_DIGEST = "0".repeat(64);
  function strictInForce(s) {
    return s.profile === "strict" && (s.rollout === "enforced" || s.rollout === "retired");
  }
  var COMPATIBILITY_WITHDRAWN_AT = Date.UTC(2026, 11, 5);

  // ../protocol/dist/pqTrust.js
  var TAG_PQ_KEY_BINDING = "flagship/pq-key-binding/v1";
  var TAG_PQ_KEY_BINDING_V2 = "flagship/pq-key-binding/v2";
  var PQ_BINDING_ROLES = ["account-irk", "admin-root", "device", "box-stk", "boot-key", "release-key", "org-seat-admin", "org-seat-member",
  // `.com`'s CA signing key (caKeyPq.ts): its ML-DSA half, named by the ca-track holder's hybrid statement.
  "ca-key"];
  var PQ_BINDING_MAX_SKEW_MS = 5 * 60 * 1e3;
  var ED25519_SIG_LEN = 64;
  var MLDSA65_PK_HEX_LEN = 1952 * 2;
  var PqTrustError = class extends Error {
    constructor(code) {
      super(code);
      __publicField(this, "code");
      this.name = "PqTrustError";
      this.code = code;
    }
  };
  var fail2 = code => {
    throw new PqTrustError(code);
  };
  var SUBJECT = /^[a-z0-9][a-z0-9._:@-]{0,252}$/;
  var HEX32 = /^[0-9a-f]{64}$/;
  var HEX_MLDSA = /^[0-9a-f]+$/;
  var HEX = /^(?:[0-9a-f]{2})*$/;
  function isPqBindingRole(r) {
    return typeof r === "string" && PQ_BINDING_ROLES.includes(r);
  }
  function checkStatement(s) {
    if (!isPqBindingRole(s.role)) fail2("binding-role");
    if (typeof s.subjectId !== "string" || !SUBJECT.test(s.subjectId)) fail2("binding-subject");
    if (typeof s.ed25519PubHex !== "string" || !HEX32.test(s.ed25519PubHex)) fail2("binding-malformed");
    if (typeof s.mldsaPubHex !== "string" || s.mldsaPubHex.length !== MLDSA65_PK_HEX_LEN || !HEX_MLDSA.test(s.mldsaPubHex)) fail2("binding-malformed");
    if (!Number.isSafeInteger(s.issuedAt) || s.issuedAt < 0) fail2("binding-malformed");
  }
  function canonicalPqKeyBinding(s) {
    checkStatement(s);
    return new TextEncoder().encode([TAG_PQ_KEY_BINDING, s.role, s.subjectId, s.ed25519PubHex, s.mldsaPubHex, String(s.issuedAt)].join("|"));
  }
  function canonicalPqKeyBindingV2(s) {
    checkStatement(s);
    if (s.role !== "release-key") fail2("binding-role");
    return new TextEncoder().encode([TAG_PQ_KEY_BINDING_V2, s.role, s.subjectId, s.ed25519PubHex, String(s.issuedAt)].join("|"));
  }
  function canonicalPqKeyBindingOf(s, version) {
    return version === 2 ? canonicalPqKeyBindingV2(s) : canonicalPqKeyBinding(s);
  }
  function pqKeyBindingPurpose(version) {
    return version === 2 ? TAG_PQ_KEY_BINDING_V2 : TAG_PQ_KEY_BINDING;
  }
  function pqBindingPublicKey(s) {
    return fromHex(s.ed25519PubHex + s.mldsaPubHex);
  }
  var verified = /* @__PURE__ */new WeakSet();
  function pqKeyBindingFromWire(w) {
    if (typeof w !== "object" || w === null || Array.isArray(w)) return fail2("binding-malformed");
    const o = w;
    const keys = Object.keys(o).sort().join(",");
    if (keys !== "ed25519PubHex,issuedAt,mldsaPubHex,role,signature,subjectId,v" || o.v !== 1 && o.v !== 2) fail2("binding-malformed");
    if (typeof o.signature !== "string" || o.signature.length > 2 * 65536 || !HEX.test(o.signature)) fail2("binding-malformed");
    const s = {
      role: o.role,
      subjectId: o.subjectId,
      ed25519PubHex: o.ed25519PubHex,
      mldsaPubHex: o.mldsaPubHex,
      issuedAt: o.issuedAt
    };
    if (typeof s.ed25519PubHex !== "string" || !HEX32.test(s.ed25519PubHex)) fail2("binding-malformed");
    if (typeof s.mldsaPubHex !== "string" || s.mldsaPubHex.length !== MLDSA65_PK_HEX_LEN || !HEX_MLDSA.test(s.mldsaPubHex)) fail2("binding-malformed");
    if (typeof s.issuedAt !== "number" || !Number.isSafeInteger(s.issuedAt) || s.issuedAt < 0) fail2("binding-malformed");
    if (!isPqBindingRole(s.role)) fail2("binding-role");
    if (typeof s.subjectId !== "string" || !SUBJECT.test(s.subjectId)) fail2("binding-subject");
    if (o.v === 2 && s.role !== "release-key") fail2("binding-malformed");
    return {
      v: o.v,
      ...s,
      signature: o.signature
    };
  }
  function verifyPqKeyBinding(wire, expect) {
    const w = pqKeyBindingFromWire(wire);
    if (w.role !== expect.role) fail2("binding-role");
    if (w.subjectId !== expect.subjectId) fail2("binding-subject");
    if (w.ed25519PubHex !== expect.ed25519PubHex.toLowerCase()) fail2("binding-key-mismatch");
    if (expect.mldsaPubHex && w.mldsaPubHex !== expect.mldsaPubHex.toLowerCase()) fail2("binding-pq-key-changed");
    if (w.issuedAt > expect.now + PQ_BINDING_MAX_SKEW_MS) fail2("binding-future");
    if (expect.minIssuedAt !== void 0 && w.issuedAt < expect.minIssuedAt) fail2("binding-stale");
    const pk = pqBindingPublicKey(w);
    const sig = fromHex(w.signature);
    try {
      parseHybridSigPublicKey(pk);
    } catch {
      fail2("bad-public-key");
    }
    try {
      hybridVerify(pk, pqKeyBindingPurpose(w.v), canonicalPqKeyBindingOf(w, w.v), sig);
    } catch (e) {
      if (e instanceof PqHybridError && e.code === "bad-public-key") fail2("bad-public-key");
      fail2("bad-signature");
    }
    const out = Object.freeze({
      role: w.role,
      subjectId: w.subjectId,
      ed25519PubHex: w.ed25519PubHex,
      mldsaPubHex: w.mldsaPubHex,
      issuedAt: w.issuedAt,
      hybridPublicKey: pk,
      keyIdHex: toHex(pqKeyId(SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, pk))
    });
    verified.add(out);
    return out;
  }
  function messagePurpose(msg) {
    const bar = msg.indexOf(124);
    if (bar <= 0) return "";
    try {
      return new TextDecoder("utf-8", {
        fatal: true
      }).decode(msg.subarray(0, bar));
    } catch {
      return "";
    }
  }
  function verifyCriticalSignature(input) {
    const {
      message,
      expectedPurpose,
      envelope,
      binding,
      policy
    } = input;
    if (!validatePurposeTag(expectedPurpose)) fail2("bad-purpose");
    if (messagePurpose(message) !== expectedPurpose) fail2("purpose-mismatch");
    const suite = envelope?.suite;
    if (suite !== "ed25519/v1" && suite !== "hybrid-ed25519-mldsa65/v1") return fail2("unknown-suite");
    if (typeof envelope.signature !== "string" || !HEX.test(envelope.signature)) fail2("bad-signature");
    const signer2 = String(input.signerEd25519PubHex ?? "").toLowerCase();
    if (!HEX32.test(signer2)) fail2("bad-public-key");
    if (binding !== null) {
      if (!verified.has(binding)) fail2("no-binding");
      if (binding.ed25519PubHex !== signer2) fail2("binding-key-mismatch");
    }
    const strict = strictInForce(policy);
    if (strict && suite !== "hybrid-ed25519-mldsa65/v1") fail2("strict-requires-hybrid");
    if (strict && binding === null) fail2("strict-requires-binding");
    const sig = fromHex(envelope.signature);
    if (suite === "hybrid-ed25519-mldsa65/v1") {
      if (binding === null) return fail2("no-binding");
      if (sig.length !== HYBRID_SIG_LEN) fail2("bad-signature");
      try {
        hybridVerify(binding.hybridPublicKey, expectedPurpose, message, sig);
      } catch {
        fail2("bad-signature");
      }
    } else {
      if (sig.length !== ED25519_SIG_LEN) fail2("bad-signature");
      if (!ed25519VerifyStrict(sig, message, fromHex(signer2))) fail2("bad-signature");
    }
    return {
      suite,
      strict
    };
  }
  function toHex(b) {
    let s = "";
    for (const x of b) s += x.toString(16).padStart(2, "0");
    return s;
  }
  function fromHex(s) {
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  // ../protocol/dist/caLeasePq.js
  var TAG_CA_LEASE_V2 = "flagship/ca-lease/v2";
  var CA_LEASE_PQ_BINDING_SUBJECT = "flagship-ca-track";
  var CA_LEASE_PQ_KIND = "CaEndorsementPq";
  var CA_LEASE_PQ_PIN = Object.freeze({
    version: 1,
    keyIds: Object.freeze(["1c07f1ffe8e6e8b89d8b8c8c14544d6f065decfa67ea76ec50c30fadaadb9434"]),
    legacyLeases: Object.freeze(["05992604e11f53b3ede67ac98c089faa8b45e23b6f543fdba1927a08df29f57f", "38d5ebb0d6ebf7742416076366ce3ef50c02273f91515224b2937c56e958c278", "6f11e97e0ce6fc6e77edf2aa2676c08fa2d73424803b5900cc22479194f4a363", "a1606216cf39cccc9d02e2d22d74874037da59f137bb065e55c9f6d9937f14a4"])
  });
  var HEX322 = /^[0-9a-f]{64}$/;
  function caLeasePqPinConfigured(pin = CA_LEASE_PQ_PIN) {
    return Array.isArray(pin?.keyIds) && pin.keyIds.length > 0;
  }
  function unsigned(e) {
    const {
      signatures: _s,
      ...rest
    } = e;
    return rest;
  }
  function caLeaseV1Digest(e) {
    try {
      return toHex2(sha256(canonicalCaEndorsement(unsigned(e))));
    } catch {
      return null;
    }
  }
  function canonicalCaLeaseV2(e, v1Digest, keyIdHex) {
    return new TextEncoder().encode([TAG_CA_LEASE_V2, e.endorsementId, v1Digest, String(e.signedBy).toLowerCase(), keyIdHex].join("|"));
  }
  function caTrackBindings(wires, pin, now) {
    const pinned = new Set(pin.keyIds.map(k => k.toLowerCase()));
    const out = /* @__PURE__ */new Map();
    for (const raw of wires) {
      try {
        const w = pqKeyBindingFromWire(raw);
        const keyId = toHex2(pqKeyId(SUITE_HYBRID_SIG_ED25519_MLDSA65_V1, pqBindingPublicKey(w)));
        if (!pinned.has(keyId)) continue;
        const b = verifyPqKeyBinding(w, {
          role: "release-key",
          subjectId: CA_LEASE_PQ_BINDING_SUBJECT,
          ed25519PubHex: w.ed25519PubHex,
          now
        });
        out.set(b.keyIdHex, b);
      } catch {}
    }
    return out;
  }
  function companionVerifies(e, digest, wire, bindings) {
    if (!wire || typeof wire !== "object") return false;
    const w = wire;
    if (w.kind !== CA_LEASE_PQ_KIND || w.version !== 2 || w.endorsementId !== e.endorsementId || w.v1Digest !== digest) return false;
    if (typeof w.keyId !== "string" || !HEX322.test(w.keyId) || typeof w.signature !== "string" || !/^(?:[0-9a-f]{2})+$/.test(w.signature)) return false;
    if (w.suite !== "hybrid-ed25519-mldsa65/v1") return false;
    const b = bindings.get(w.keyId);
    if (!b || b.ed25519PubHex !== String(e.signedBy).toLowerCase()) return false;
    try {
      hybridVerify(b.hybridPublicKey, TAG_CA_LEASE_V2, canonicalCaLeaseV2(e, digest, w.keyId), fromHex2(w.signature));
      return true;
    } catch {
      return false;
    }
  }
  function gateCaLeasesPq(leases, material, opts) {
    const pin = opts.pin ?? CA_LEASE_PQ_PIN;
    if (!caLeasePqPinConfigured(pin)) return {
      pinned: false,
      accepted: [...leases],
      refused: []
    };
    const bindings = caTrackBindings(material?.bindings ?? [], pin, opts.now);
    const companions = Array.isArray(material?.endorsements) ? material.endorsements : [];
    const out = {
      pinned: true,
      accepted: [],
      refused: []
    };
    for (const e of leases) {
      const digest = caLeaseV1Digest(e);
      if (!digest) {
        out.refused.push({
          endorsementId: String(e?.endorsementId),
          code: "lease-malformed"
        });
        continue;
      }
      if (pin.legacyLeases.includes(digest)) {
        out.accepted.push(e);
        continue;
      }
      const mine = companions.filter(c => c?.endorsementId === e.endorsementId);
      if (mine.some(c => companionVerifies(e, digest, c, bindings))) out.accepted.push(e);else out.refused.push({
        endorsementId: e.endorsementId,
        code: mine.length ? "pq-invalid" : "pq-missing"
      });
    }
    return out;
  }
  function toHex2(b) {
    let s = "";
    for (const x of b) s += x.toString(16).padStart(2, "0");
    return s;
  }
  function fromHex2(s) {
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  // ../protocol/dist/releasePqPin.js
  var RELEASE_PQ_PIN = Object.freeze({
    version: 1,
    keyIds: Object.freeze(["1c07f1ffe8e6e8b89d8b8c8c14544d6f065decfa67ea76ec50c30fadaadb9434"]),
    requirePqAfter: {
      releaseId: "978ca58f-a29a-4857-8afc-6dd6238ed223",
      commitHash: "dbdf2e08875ae55d9b575f390a29810670f9a54d"
    }
  });

  // ../protocol/dist/releaseEndorsementPq.js
  var RELEASE_STRICT_POLICY = Object.freeze({
    scope: {
      kind: "installation",
      id: "flagship-release"
    },
    profile: "strict",
    rollout: "enforced",
    generation: 1,
    headDigest: GENESIS_DIGEST,
    enforcedEver: true
  });

  // ../protocol/dist/caKeyPq.js
  var TAG_CA_KEY_PQ = "flagship/ca-key-pq/v1";
  var CA_KEY_PQ_KIND = "CaKeyPq";
  var CA_KEY_BINDING_SUBJECT = "flagship-ca";
  var HEX323 = /^[0-9a-f]{64}$/;
  var SIGHEX = /^(?:[0-9a-f]{2})+$/;
  function canonicalCaKeyPq(s) {
    if (!HEX323.test(s.caEd25519PubHex) || !HEX323.test(s.caKeyId) || !HEX323.test(s.holderKeyId)) throw new Error(`${TAG_CA_KEY_PQ}: bad key`);
    if (!Number.isSafeInteger(s.issuedAt) || s.issuedAt < 0) throw new Error(`${TAG_CA_KEY_PQ}: bad issuedAt`);
    return new TextEncoder().encode([TAG_CA_KEY_PQ, s.caEd25519PubHex, s.caKeyId, s.holderKeyId, String(s.issuedAt)].join("|"));
  }
  function fromHex3(s) {
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  function verifyCaKeyPq(wire, opts) {
    const pin = opts.pin ?? CA_LEASE_PQ_PIN;
    if (!caLeasePqPinConfigured(pin)) return {
      ok: false,
      reason: "ca-pq-pin-unconfigured"
    };
    if (!wire || typeof wire !== "object") return {
      ok: false,
      reason: "ca-pq-malformed"
    };
    const w = wire;
    if (w.kind !== CA_KEY_PQ_KIND || w.version !== 1 || typeof w.signature !== "string" || !SIGHEX.test(w.signature)) return {
      ok: false,
      reason: "ca-pq-malformed"
    };
    let st;
    try {
      st = canonicalCaKeyPq({
        caEd25519PubHex: w.caEd25519PubHex,
        caKeyId: w.caKeyId,
        holderKeyId: w.holderKeyId,
        issuedAt: w.issuedAt
      });
    } catch {
      return {
        ok: false,
        reason: "ca-pq-malformed"
      };
    }
    if (!opts.authorizedCaKeys.map(k => k.toLowerCase()).includes(w.caEd25519PubHex)) return {
      ok: false,
      reason: "ca-pq-not-authorized"
    };
    let binding;
    try {
      binding = verifyPqKeyBinding(w.binding, {
        role: "ca-key",
        subjectId: CA_KEY_BINDING_SUBJECT,
        ed25519PubHex: w.caEd25519PubHex,
        now: opts.now
      });
    } catch {
      return {
        ok: false,
        reason: "ca-pq-binding"
      };
    }
    if (binding.keyIdHex !== w.caKeyId) return {
      ok: false,
      reason: "ca-pq-key-mismatch"
    };
    const holder = caTrackBindings(opts.holderBindings, pin, opts.now).get(w.holderKeyId);
    if (!holder) return {
      ok: false,
      reason: "ca-pq-holder-unknown"
    };
    try {
      hybridVerify(holder.hybridPublicKey, TAG_CA_KEY_PQ, st, fromHex3(w.signature));
    } catch {
      return {
        ok: false,
        reason: "ca-pq-statement"
      };
    }
    return {
      ok: true,
      binding
    };
  }
  function verifyCaHybridArtifact(input) {
    const k = verifyCaKeyPq(input.caPq, input);
    if (!k.ok) return k;
    try {
      verifyCriticalSignature({
        message: input.message,
        expectedPurpose: input.purpose,
        envelope: {
          suite: "hybrid-ed25519-mldsa65/v1",
          signature: input.signatureHex
        },
        signerEd25519PubHex: k.binding.ed25519PubHex,
        binding: k.binding,
        policy: RELEASE_STRICT_POLICY
      });
    } catch {
      return {
        ok: false,
        reason: "ca-pq-signature"
      };
    }
    return {
      ok: true,
      caEd25519PubHex: k.binding.ed25519PubHex
    };
  }

  // ../protocol/dist/serviceBlessing.js
  var SERVICE_BLESSING_DEFAULT_TTL_MS = 26 * 60 * 6e4;

  // ../protocol/dist/gf256.js
  var PRIM_POLY = 285;
  var exp_ = new Uint8Array(512);
  var log_ = new Uint8Array(256);
  var acc = 1;
  for (let i = 0; i < 255; i++) {
    exp_[i] = acc;
    log_[acc] = i;
    acc = acc << 1;
    if (acc & 256) acc = acc ^ PRIM_POLY;
  }
  for (let i = 255; i < 512; i++) exp_[i] = exp_[i - 255];

  // ../protocol/dist/manifest.js
  var NAME_RE = new RegExp(`^[a-z0-9][a-z0-9-]{0,${APP_SLUG_MAX - 1}}$`);

  // ../protocol/dist/overlay.js
  var OVERLAY_PREFIX_BYTES = Uint8Array.of(253, 33, 78, 126, 218, 228);

  // ../protocol/dist/lanHint.js
  var LAN_HINT_MAX_TTL_MS = 24 * 60 * 6e4;
  var CLOCK_SKEW_MS = 5 * 6e4;

  // ../protocol/dist/directAccess.js
  var CLOCK_SKEW_MS2 = 5 * 6e4;

  // ../protocol/dist/dnsPlan.js
  var MULTI_LABEL_PUBLIC_SUFFIXES = ["ac.uk", "co.uk", "gov.uk", "ltd.uk", "me.uk", "net.uk", "org.uk", "plc.uk", "sch.uk", "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "asn.au", "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "geek.nz", "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "gr.jp", "ad.jp", "ed.jp", "lg.jp", "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr", "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "com.hk", "net.hk", "org.hk", "edu.hk", "gov.hk", "com.tw", "net.tw", "org.tw", "edu.tw", "gov.tw", "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg", "com.my", "net.my", "org.my", "edu.my", "gov.my", "co.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in", "ac.in", "edu.in", "gov.in", "co.id", "or.id", "ac.id", "go.id", "web.id", "my.id", "com.ph", "net.ph", "org.ph", "gov.ph", "edu.ph", "co.th", "in.th", "ac.th", "go.th", "or.th", "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn", "com.pk", "net.pk", "org.pk", "edu.pk", "gov.pk", "com.br", "net.br", "org.br", "gov.br", "edu.br", "art.br", "blog.br", "eco.br", "app.br", "dev.br", "com.ar", "net.ar", "org.ar", "gob.ar", "edu.ar", "com.mx", "net.mx", "org.mx", "gob.mx", "edu.mx", "com.co", "net.co", "org.co", "gov.co", "edu.co", "com.pe", "net.pe", "org.pe", "gob.pe", "edu.pe", "com.ve", "net.ve", "org.ve", "gob.ve", "cl.cl", "co.za", "org.za", "net.za", "gov.za", "ac.za", "web.za", "com.ng", "net.ng", "org.ng", "gov.ng", "edu.ng", "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke", "com.gh", "org.gh", "gov.gh", "edu.gh", "co.ug", "or.ug", "ac.ug", "go.ug", "co.tz", "or.tz", "ac.tz", "go.tz", "com.eg", "net.eg", "org.eg", "gov.eg", "edu.eg", "co.ma", "net.ma", "org.ma", "gov.ma", "ac.ma", "com.cm", "net.cm", "co.cm", "gov.cm", "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "gen.tr", "biz.tr", "info.tr", "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il", "com.sa", "net.sa", "org.sa", "gov.sa", "edu.sa", "co.ae", "net.ae", "org.ae", "gov.ae", "ac.ae", "com.ua", "net.ua", "org.ua", "gov.ua", "edu.ua", "in.ua", "kiev.ua", "com.ru", "net.ru", "org.ru", "msk.ru", "spb.ru", "com.pl", "net.pl", "org.pl", "gov.pl", "edu.pl", "waw.pl", "biz.pl", "info.pl", "co.at", "or.at", "ac.at", "gv.at", "com.es", "nom.es", "org.es", "gob.es", "edu.es", "com.pt", "org.pt", "gov.pt", "edu.pt", "co.it", "gov.it", "edu.it", "com.gr", "net.gr", "org.gr", "gov.gr", "edu.gr", "com.cy", "net.cy", "org.cy", "gov.cy", "co.hu", "org.hu", "info.hu", "com.ro", "org.ro", "info.ro", "nom.ro", "co.rs", "org.rs", "edu.rs", "in.rs", "com.hr", "from.hr", "iz.hr", "co.no", "priv.no", "co.uz", "com.uz", "com.kz", "org.kz", "github.io", "gitlab.io", "pages.dev", "workers.dev", "netlify.app", "vercel.app", "herokuapp.com", "fly.dev", "appspot.com", "blogspot.com", "cloudfront.net", "azurewebsites.net", "web.app", "firebaseapp.com", "duckdns.org", "no-ip.org", "dyndns.org", "ngrok.io", "ngrok.app", "onrender.com", "glitch.me"];
  var PUBLIC_SUFFIX_SET = new Set(MULTI_LABEL_PUBLIC_SUFFIXES);

  // ../protocol/dist/serviceCert.js
  var SERVICE_CERT_AUTHORITY_MAX_TTL_MS = 60 * 6e4;

  // ../protocol/dist/boxKem.js
  var BOX_SEAL_SENDER = new Uint8Array(32);
  var KEM_PK_HEX = 1216 * 2;
  var enc = new TextEncoder();

  // ../protocol/dist/builderPairing.js
  var enc2 = s => new TextEncoder().encode(s);
  var RELAY_SALT = enc2("flagship/qr/v1");
  var ENC_INFO = enc2("flagship/qr/enc/v1");
  var SAS_INFO = enc2("flagship/qr/sas/v1");
  var SID_TAG = enc2("flagship/builder-sid/v1");

  // ../protocol/dist/debugAccess.js
  var DEBUG_ACCESS_HOUR_MS = 60 * 60 * 1e3;
  var DEBUG_ACCESS_DEFAULT_MS = 24 * DEBUG_ACCESS_HOUR_MS;
  var DEBUG_ACCESS_MAX_MS = 7 * 24 * DEBUG_ACCESS_HOUR_MS;

  // ../protocol/dist/accountMetadata.js
  var encoder = new TextEncoder();
  var decoder = new TextDecoder("utf-8", {
    fatal: true
  });

  // ../protocol/dist/appAccess.js
  var LABEL = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
  var HOST_RE = new RegExp(`^${LABEL}(\\.${LABEL})+$`);

  // ../protocol/dist/identityAssertion.js
  var MASTER_EVIDENCE_SKEW_MS = 5 * 6e4;

  // ../protocol/dist/accountKeyAttestation.js
  var ACCOUNT_KEY_ATTESTATION_TTL_MS = 14 * 24 * 36e5;
  var SHARE_KEY_ATTESTATION_REQUEST_SKEW_MS = 5 * 6e4;

  // ../protocol/dist/serverShare.js
  var TAG_SERVER_SHARE = "flagship/server-share/v1";
  var TAG_SERVER_SHARE_REVOKE = "flagship/server-share-revoke/v1";
  var TAG_SERVER_SHARE_ACCEPT = "flagship/server-share-accept/v1";
  var TAG_SERVER_SHARE_LEAVE = "flagship/server-share-leave/v1";
  var TAG_SERVER_SHARE_SESSION = "flagship/server-share-session/v1";
  var TAG_SERVER_SHARE_OFFER = "flagship/server-share-offer/v1";
  var TAG_SERVER_SHARE_LIST = "flagship/server-share-list/v1";
  var TAG_SERVER_SHARE_UNLOCK = "flagship/server-share-unlock/v1";
  var TAG_SHARE_INBOX = "flagship/share-inbox/v1";
  var TAG_SERVER_SHARE_PUSH = "flagship/server-share-push/v1";
  var TAG_SERVER_SHARE_UPDATE = "flagship/server-share-update/v1";
  var TAG_SERVER_SHARE_ACCEPT_ADMIN = "flagship/server-share-accept-admin/v1";
  var SHARE_OFFER_TTL_MS = 7 * 24 * 3600 * 1e3;
  var SHARE_LABEL_MAX = 64;
  var SHARE_UNLOCK_OFF = "off";
  var SHARE_PUSH_PLATFORMS = ["apns", "fcm", "webpush", "unifiedpush"];
  var HEX324 = /^[0-9a-f]{32}$/;
  var HEX40 = /^[0-9a-f]{40}$/;
  var HEX64 = /^[0-9a-f]{64}$/;
  var enc3 = new TextEncoder();
  function serverShareGrantCanonicalBytes(g) {
    domain(g.serverDomain);
    checkShareId(g.shareId);
    checkHex64("memberPubHex", g.memberPubHex);
    if (g.level !== "view" && g.level !== "manage") throw new Error("server-share: level must be view or manage");
    bool("unlockAtBoot", g.unlockAtBoot);
    bool("seeAppData", g.seeAppData);
    if (normalizeShareLabel(g.label) !== g.label) throw new Error("server-share: label must be 1-64 trimmed characters");
    time("issuedAt", g.issuedAt);
    return join(TAG_SERVER_SHARE, [g.serverDomain, g.shareId, g.memberPubHex, g.level, g.unlockAtBoot ? "1" : "0", g.seeAppData ? "1" : "0", g.label, String(g.issuedAt)]);
  }
  function serverShareRevokeCanonicalBytes(r) {
    domain(r.serverDomain);
    checkShareId(r.shareId);
    time("issuedAt", r.issuedAt);
    return join(TAG_SERVER_SHARE_REVOKE, [r.serverDomain, r.shareId, String(r.issuedAt)]);
  }
  function serverShareAcceptCanonicalBytes(a) {
    domain(a.serverDomain);
    checkShareId(a.shareId);
    checkHex64("memberPubHex", a.memberPubHex);
    time("acceptedAt", a.acceptedAt);
    return join(TAG_SERVER_SHARE_ACCEPT, [a.serverDomain, a.shareId, a.memberPubHex, String(a.acceptedAt)]);
  }
  function serverShareAcceptAdminCanonicalBytes(a) {
    domain(a.serverDomain);
    checkShareId(a.shareId);
    checkHex64("memberPubHex", a.memberPubHex);
    time("acceptedAt", a.acceptedAt);
    if (a.keyKind !== "share") throw new Error("server-share: keyKind must be share");
    checkHex64("keyPubHex", a.keyPubHex);
    return join(TAG_SERVER_SHARE_ACCEPT_ADMIN, [a.serverDomain, a.shareId, a.memberPubHex, String(a.acceptedAt), a.keyKind, a.keyPubHex]);
  }
  function serverShareLeaveCanonicalBytes(l) {
    domain(l.serverDomain);
    checkShareId(l.shareId);
    checkHex64("memberPubHex", l.memberPubHex);
    time("issuedAt", l.issuedAt);
    return join(TAG_SERVER_SHARE_LEAVE, [l.serverDomain, l.shareId, l.memberPubHex, String(l.issuedAt)]);
  }
  function serverShareSessionCanonicalBytes(s) {
    domain(s.serverDomain);
    checkShareId(s.shareId);
    checkHex64("memberPubHex", s.memberPubHex);
    checkHex64("nonceHex", s.nonceHex);
    time("issuedAt", s.issuedAt);
    return join(TAG_SERVER_SHARE_SESSION, [s.serverDomain, s.shareId, s.memberPubHex, s.nonceHex, String(s.issuedAt)]);
  }
  function serverShareOfferCanonicalBytes(o) {
    nonEmpty("username", o.username);
    domain(o.serverDomain);
    checkShareId(o.shareId);
    checkHex64("tokenHash", o.tokenHash);
    checkHex64("offerSha256", o.offerSha256);
    checkHex64("ownerSha256", o.ownerSha256);
    time("expiresAt", o.expiresAt);
    time("issuedAt", o.issuedAt);
    return join(TAG_SERVER_SHARE_OFFER, [o.username, o.serverDomain, o.shareId, o.tokenHash, o.offerSha256, o.ownerSha256, String(o.expiresAt), String(o.issuedAt)]);
  }
  function serverShareListCanonicalBytes(l) {
    nonEmpty("username", l.username);
    time("issuedAt", l.issuedAt);
    return join(TAG_SERVER_SHARE_LIST, [l.username, String(l.issuedAt)]);
  }
  function serverShareUnlockCanonicalBytes(u) {
    domain(u.serverDomain);
    checkShareId(u.shareId);
    checkHex64("memberPubHex", u.memberPubHex);
    if (u.sealedSha256 !== SHARE_UNLOCK_OFF) checkHex64("sealedSha256", u.sealedSha256);
    time("issuedAt", u.issuedAt);
    return join(TAG_SERVER_SHARE_UNLOCK, [u.serverDomain, u.shareId, u.memberPubHex, u.sealedSha256, String(u.issuedAt)]);
  }
  function shareInboxRequestCanonicalBytes(r) {
    checkHex64("inboxPubHex", r.inboxPubHex);
    if (r.op !== "put" && r.op !== "list" && r.op !== "delete") throw new Error("share-inbox: op must be put, list or delete");
    if (r.op === "list") {
      if (r.entryId !== "") throw new Error("share-inbox: list takes no entryId");
    } else if (!HEX324.test(r.entryId)) {
      throw new Error("share-inbox: entryId must be 32 lowercase hex");
    }
    if (r.op === "put") checkHex64("ctSha256", r.ctSha256);else if (r.ctSha256 !== "") throw new Error("share-inbox: only put carries ctSha256");
    time("issuedAt", r.issuedAt);
    return join(TAG_SHARE_INBOX, [r.inboxPubHex, r.op, r.entryId, r.ctSha256, String(r.issuedAt)]);
  }
  function serverSharePushCanonicalBytes(p) {
    domain(p.serverDomain);
    checkShareId(p.shareId);
    checkHex64("memberPubHex", p.memberPubHex);
    if (p.op !== "put" && p.op !== "delete") throw new Error("server-share: push op must be put or delete");
    if (!SHARE_PUSH_PLATFORMS.includes(p.platform)) throw new Error("server-share: push platform must be apns, fcm, webpush or unifiedpush");
    checkHex64("tokenSha256", p.tokenSha256);
    time("issuedAt", p.issuedAt);
    return join(TAG_SERVER_SHARE_PUSH, [p.serverDomain, p.shareId, p.memberPubHex, p.op, p.platform, p.tokenSha256, String(p.issuedAt)]);
  }
  function serverShareUpdateCanonicalBytes(u) {
    domain(u.serverDomain);
    checkShareId(u.shareId);
    checkHex64("memberPubHex", u.memberPubHex);
    if (typeof u.targetCommit !== "string" || !HEX40.test(u.targetCommit)) throw new Error("server-share: targetCommit must be 40 lowercase hex");
    if (typeof u.fromCommit !== "string" || !HEX40.test(u.fromCommit)) throw new Error("server-share: fromCommit must be 40 lowercase hex");
    checkHex64("nonce", u.nonce);
    time("issuedAt", u.issuedAt);
    return join(TAG_SERVER_SHARE_UPDATE, [u.serverDomain, u.shareId, u.memberPubHex, u.targetCommit, u.fromCommit, u.nonce, String(u.issuedAt)]);
  }
  function signer(canon) {
    return (v, s) => resolveMsgSigner(s)(canon(v));
  }
  function verifier(canon) {
    return (v, sig, pub) => {
      try {
        return edHardened.verify(sig, canon(v), pub);
      } catch {
        return false;
      }
    };
  }
  var signServerShareGrant = signer(serverShareGrantCanonicalBytes);
  var verifyServerShareGrant = verifier(serverShareGrantCanonicalBytes);
  var signServerShareRevoke = signer(serverShareRevokeCanonicalBytes);
  var verifyServerShareRevoke = verifier(serverShareRevokeCanonicalBytes);
  var signServerShareAccept = signer(serverShareAcceptCanonicalBytes);
  var verifyServerShareAccept = verifier(serverShareAcceptCanonicalBytes);
  var signServerShareAcceptAdmin = signer(serverShareAcceptAdminCanonicalBytes);
  var verifyServerShareAcceptAdmin = verifier(serverShareAcceptAdminCanonicalBytes);
  var signServerShareLeave = signer(serverShareLeaveCanonicalBytes);
  var verifyServerShareLeave = verifier(serverShareLeaveCanonicalBytes);
  var signServerShareSession = signer(serverShareSessionCanonicalBytes);
  var verifyServerShareSession = verifier(serverShareSessionCanonicalBytes);
  var signServerShareOffer = signer(serverShareOfferCanonicalBytes);
  var verifyServerShareOffer = verifier(serverShareOfferCanonicalBytes);
  var signServerShareList = signer(serverShareListCanonicalBytes);
  var verifyServerShareList = verifier(serverShareListCanonicalBytes);
  var signServerShareUnlock = signer(serverShareUnlockCanonicalBytes);
  var verifyServerShareUnlock = verifier(serverShareUnlockCanonicalBytes);
  var signShareInboxRequest = signer(shareInboxRequestCanonicalBytes);
  var verifyShareInboxRequest = verifier(shareInboxRequestCanonicalBytes);
  var signServerSharePush = signer(serverSharePushCanonicalBytes);
  var verifyServerSharePush = verifier(serverSharePushCanonicalBytes);
  var signServerShareUpdate = signer(serverShareUpdateCanonicalBytes);
  var verifyServerShareUpdate = verifier(serverShareUpdateCanonicalBytes);
  function parsed(canon, build) {
    return v => {
      const o = obj(v);
      if (!o) return null;
      const out = build(o);
      if (!out) return null;
      try {
        canon(out);
      } catch {
        return null;
      }
      return out;
    };
  }
  var str = v => typeof v === "string";
  var parseServerShareGrant = parsed(serverShareGrantCanonicalBytes, o => str(o.serverDomain) && str(o.shareId) && str(o.memberPubHex) && (o.level === "view" || o.level === "manage") && typeof o.unlockAtBoot === "boolean" && typeof o.seeAppData === "boolean" && str(o.label) && isTime(o.issuedAt) ? {
    serverDomain: o.serverDomain,
    shareId: o.shareId,
    memberPubHex: o.memberPubHex,
    level: o.level,
    unlockAtBoot: o.unlockAtBoot,
    seeAppData: o.seeAppData,
    label: o.label,
    issuedAt: o.issuedAt
  } : null);
  var parseServerShareRevoke = parsed(serverShareRevokeCanonicalBytes, o => str(o.serverDomain) && str(o.shareId) && isTime(o.issuedAt) ? {
    serverDomain: o.serverDomain,
    shareId: o.shareId,
    issuedAt: o.issuedAt
  } : null);
  var parseServerShareAccept = parsed(serverShareAcceptCanonicalBytes, o => str(o.serverDomain) && str(o.shareId) && str(o.memberPubHex) && isTime(o.acceptedAt) ? {
    serverDomain: o.serverDomain,
    shareId: o.shareId,
    memberPubHex: o.memberPubHex,
    acceptedAt: o.acceptedAt
  } : null);
  var parseServerShareAcceptAdmin = parsed(serverShareAcceptAdminCanonicalBytes, o => str(o.serverDomain) && str(o.shareId) && str(o.memberPubHex) && isTime(o.acceptedAt) && o.keyKind === "share" && str(o.keyPubHex) ? {
    serverDomain: o.serverDomain,
    shareId: o.shareId,
    memberPubHex: o.memberPubHex,
    acceptedAt: o.acceptedAt,
    keyKind: o.keyKind,
    keyPubHex: o.keyPubHex
  } : null);
  var parseServerShareLeave = parsed(serverShareLeaveCanonicalBytes, o => str(o.serverDomain) && str(o.shareId) && str(o.memberPubHex) && isTime(o.issuedAt) ? {
    serverDomain: o.serverDomain,
    shareId: o.shareId,
    memberPubHex: o.memberPubHex,
    issuedAt: o.issuedAt
  } : null);
  var parseServerShareSession = parsed(serverShareSessionCanonicalBytes, o => str(o.serverDomain) && str(o.shareId) && str(o.memberPubHex) && str(o.nonceHex) && isTime(o.issuedAt) ? {
    serverDomain: o.serverDomain,
    shareId: o.shareId,
    memberPubHex: o.memberPubHex,
    nonceHex: o.nonceHex,
    issuedAt: o.issuedAt
  } : null);
  var parseServerShareOffer = parsed(serverShareOfferCanonicalBytes, o => str(o.username) && str(o.serverDomain) && str(o.shareId) && str(o.tokenHash) && str(o.offerSha256) && str(o.ownerSha256) && isTime(o.expiresAt) && isTime(o.issuedAt) ? {
    username: o.username,
    serverDomain: o.serverDomain,
    shareId: o.shareId,
    tokenHash: o.tokenHash,
    offerSha256: o.offerSha256,
    ownerSha256: o.ownerSha256,
    expiresAt: o.expiresAt,
    issuedAt: o.issuedAt
  } : null);
  var parseServerShareList = parsed(serverShareListCanonicalBytes, o => str(o.username) && isTime(o.issuedAt) ? {
    username: o.username,
    issuedAt: o.issuedAt
  } : null);
  var parseServerShareUnlock = parsed(serverShareUnlockCanonicalBytes, o => str(o.serverDomain) && str(o.shareId) && str(o.memberPubHex) && str(o.sealedSha256) && isTime(o.issuedAt) ? {
    serverDomain: o.serverDomain,
    shareId: o.shareId,
    memberPubHex: o.memberPubHex,
    sealedSha256: o.sealedSha256,
    issuedAt: o.issuedAt
  } : null);
  var parseShareInboxRequest = parsed(shareInboxRequestCanonicalBytes, o => str(o.inboxPubHex) && (o.op === "put" || o.op === "list" || o.op === "delete") && str(o.entryId) && str(o.ctSha256) && isTime(o.issuedAt) ? {
    inboxPubHex: o.inboxPubHex,
    op: o.op,
    entryId: o.entryId,
    ctSha256: o.ctSha256,
    issuedAt: o.issuedAt
  } : null);
  var parseServerSharePush = parsed(serverSharePushCanonicalBytes, o => str(o.serverDomain) && str(o.shareId) && str(o.memberPubHex) && (o.op === "put" || o.op === "delete") && str(o.platform) && str(o.tokenSha256) && isTime(o.issuedAt) ? {
    serverDomain: o.serverDomain,
    shareId: o.shareId,
    memberPubHex: o.memberPubHex,
    op: o.op,
    platform: o.platform,
    tokenSha256: o.tokenSha256,
    issuedAt: o.issuedAt
  } : null);
  var parseServerShareUpdate = parsed(serverShareUpdateCanonicalBytes, o => str(o.serverDomain) && str(o.shareId) && str(o.memberPubHex) && str(o.targetCommit) && str(o.fromCommit) && str(o.nonce) && isTime(o.issuedAt) ? {
    serverDomain: o.serverDomain,
    shareId: o.shareId,
    memberPubHex: o.memberPubHex,
    targetCommit: o.targetCommit,
    fromCommit: o.fromCommit,
    nonce: o.nonce,
    issuedAt: o.issuedAt
  } : null);
  function normalizeShareLabel(raw) {
    const t = raw.trim();
    if (t.length === 0 || [...t].length > SHARE_LABEL_MAX) return null;
    if (/[|\u0000-\u001f\u007f]/.test(t)) return null;
    return t;
  }
  function join(tag, fields) {
    return enc3.encode([tag, ...fields].join("|"));
  }
  function domain(v) {
    nonEmpty("serverDomain", v);
  }
  function nonEmpty(name, v) {
    if (typeof v !== "string" || v.length === 0) throw new Error(`server-share: empty ${name}`);
    legacyFieldGuard(name, v);
  }
  function checkShareId(v) {
    if (typeof v !== "string" || !HEX324.test(v)) throw new Error("server-share: shareId must be 32 lowercase hex");
  }
  function checkHex64(name, v) {
    if (typeof v !== "string" || !HEX64.test(v)) throw new Error(`server-share: ${name} must be 64 lowercase hex`);
  }
  function bool(name, v) {
    if (typeof v !== "boolean") throw new Error(`server-share: ${name} must be a boolean`);
  }
  function time(name, v) {
    if (!isTime(v)) throw new Error(`server-share: bad ${name}`);
  }
  function isTime(v) {
    return typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
  }
  function obj(v) {
    return typeof v === "object" && v !== null && !Array.isArray(v) ? v : null;
  }

  // ../protocol/dist/identityRollover.js
  var ROLLOVER_KEY_ATTESTATION_TTL_MS = 7 * 24 * 36e5;
  var ROLLOVER_MAX_AHEAD_MS = 5 * 6e4;
  var DNS_LABEL2 = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
  var DOMAIN_RE = new RegExp(`^(?=.{3,253}$)${DNS_LABEL2}(?:\\.${DNS_LABEL2})+$`);
  var enc4 = new TextEncoder();

  // ../protocol/dist/companionDelegation.js
  var COMPANION_DELEGATION_MAX_MS = 24 * 36e5;

  // ../protocol/dist/watchBootDelegate.js
  var WATCH_BOOT_MAX_MS = 7 * 24 * 36e5;

  // ../protocol/dist/releaseMetadata.js
  var REPORT_KEYS = ["commit", "artifactSha256", "securityVersion", "revocationEpoch", "lastUpdateResult", "reportedAt"].sort().join(",");

  // ../protocol/dist/updateReceipt.js
  var CANARY_STAGES = [1, 5, 20, 50, 100];
  var KEYS = ["format", "release", "cohort", "healthGate", "rolledBack", "arch", "stack", "nonce"].sort().join(",");
  var COHORTS = CANARY_STAGES.map(String);

  // ../protocol/dist/serverWildcardGrant.js
  var SERVER_WILDCARD_GRANT_MAX_AGE_MS = 180 * 864e5;
  var SERVER_WILDCARD_GRANT_RENEW_AFTER_MS = 90 * 864e5;
  var GRANT_FUTURE_SKEW_MS = 5 * 6e4;

  // ../protocol/dist/bootSuspension.js
  var MAX_SUSPENSION_COUNTER = 2 ** 31 - 1;
  var SUSPENSION_MAX_AGE_MS = 5 * 6e4;

  // ../protocol/dist/boxReleaseConfig.js
  var BOX_RELEASE = {
    /** The exact source commit new servers install. Never a branch or a tag. */
    commit: "c9eb06aa44f6fb0ee10eacb618bae4bbb51d9101",
    /** The manifest sequence a box must not go below. */
    minSequence: 6,
    artifactBase: "https://flagshipserver.com/build/iso",
    trust: {
      threshold: 1,
      keys: ["2137e739f00550b0e6a33a75366ebaf16f66f3492f733d0a8010ba91ab5e71d7"],
      /** The hybrid PQ pin (boxArtifactPq.ts): signers' key ids, and manifests from before the cut-over. */
      pq: {
        keyIds: ["1c07f1ffe8e6e8b89d8b8c8c14544d6f065decfa67ea76ec50c30fadaadb9434"],
        legacyManifests: []
      }
    },
    /** The installer's arguments for the PQ pin; empty while the pin names no key. */
    pqInstallerArgs: ' --pq-key-ids "1c07f1ffe8e6e8b89d8b8c8c14544d6f065decfa67ea76ec50c30fadaadb9434"',
    /** The lowest Node a box may run. */
    nodeFloor: "24.22.1",
    /** What a new box is built on: Podman + the Rust path, or Docker + TS (the release gym decides). */
    newBoxStack: "arch-v2",
    /** Whether a box turns the policed app browser on (SEC-BROWSER-002): on only when the release gym proved it. */
    appBrowser: true
  };

  // ../protocol/dist/boxArtifactPq.js
  var BOX_ARTIFACT_PQ_PIN = Object.freeze({
    version: 1,
    keyIds: Object.freeze([...BOX_RELEASE.trust.pq.keyIds]),
    legacyManifests: Object.freeze([...BOX_RELEASE.trust.pq.legacyManifests])
  });

  // ../protocol/dist/boxProxy.js
  var BOX_PROXY_MAX_SKEW_MS = 10 * 6e4;

  // ../protocol/dist/ohttp.js
  var KEM_XWING = 25722;
  var KDF_HKDF_SHA256 = 1;
  var AEAD_AES_128_GCM = 1;
  var NK = 16;
  var NN = 12;
  var te = new TextEncoder();
  function concat2(...parts) {
    let n = 0;
    for (const p of parts) n += p.length;
    const out = new Uint8Array(n);
    let o = 0;
    for (const p of parts) {
      out.set(p, o);
      o += p.length;
    }
    return out;
  }
  function u16(n) {
    return Uint8Array.of(n >> 8 & 255, n & 255);
  }
  var HPKE_SUITE = concat2(te.encode("HPKE"), u16(KEM_XWING), u16(KDF_HKDF_SHA256), u16(AEAD_AES_128_GCM));
  var HPKE_V1 = te.encode("HPKE-v1");
  var REQUEST_LABEL = te.encode("message/bhttp request");
  var RESPONSE_LABEL = te.encode("message/bhttp response");
  var SECRET_LEN = Math.max(NN, NK);

  // ../protocol/dist/ohttpClient.js
  var te2 = new TextEncoder();

  // ../protocol/dist/ohttpPrivacy.js
  var DIRECT_BEFORE_LAPSE_MS = 24 * 36e5;

  // ../protocol/dist/ohttpCommunity.js
  var COMMUNITY_LIST_TTL_MS = 48 * 36e5;
  var COMMUNITY_PICK_EPOCH_MS = 7 * 864e5;
  var CLOCK_SKEW_MS3 = 5 * 6e4;
  var te3 = new TextEncoder();

  // ../protocol/dist/boxProxyLane.js
  var BOX_PROXY_LANE_MAX_SKEW_MS = 10 * 6e4;
  var BOX_PROXY_LANE_ORDER_TTL_MS = 7 * 24 * 36e5;
  var te4 = new TextEncoder();

  // ../protocol/dist/appSyncCrown.js
  var APP_SYNC_CLAIM_MAX_SKEW_MS = 5 * 6e4;

  // ../protocol/dist/rescue.js
  var RESCUE_HELLO_TTL_MS = 2 * 6e4;
  var CLOCK_SKEW_MS4 = 2 * 6e4;

  // ../protocol/dist/pushSeal.js
  var te5 = new TextEncoder();

  // ../protocol/dist/serverBackup.js
  var BACKUP_FRAME_BYTES = 1024 * 1024;
  var BACKUP_FILE_MAX_BYTES = 256 * 1024;

  // ../protocol/dist/accountBackupRecipient.js
  var enc5 = new TextEncoder();

  // ../protocol/dist/serverBackupV3.js
  var BACKUP_V3_FILE_MAX = 256 * 1024;
  var enc6 = new TextEncoder();

  // ../protocol/dist/serverRestoreMerge.js
  var RESTORE_MERGE_ORDER_MAX_AGE_MS = 10 * 6e4;
  var RESTORE_MERGE_PLAN_MAX_TTL_MS = 24 * 60 * 6e4;
  var LABEL2 = "[a-z0-9](?:-?[a-z0-9]){0,31}";
  var SERVICE_ID = new RegExp(`^${LABEL2}--${LABEL2}$`);

  // ../protocol/dist/peerBackupNet.js
  var te6 = new TextEncoder();
  var PB_NETWORK_DEFAULT = {
    brickBytes: 4 * 1024 * 1024,
    leafBytes: 1024,
    k: 4,
    n: 8,
    slotBricks: 64,
    leaseMs: 90 * 24 * 60 * 6e4,
    diversity: "account+network"
  };
  var ZERO_IV = new Uint8Array(16);
  var LEAF_PREFIX = new Uint8Array([0]);
  var NODE_PREFIX = new Uint8Array([1]);
  var PB_MAILBOX_EPOCH_MS = 7 * 24 * 60 * 6e4;

  // ../protocol/dist/peerBackupMail.js
  var te7 = new TextEncoder();
  var td = new TextDecoder();
  var ENC = HYBRID_SEAL_ENC_LEN;
  var REQ_HEAD = 1 + ENC + 12;
  var MAX_HEADER = 256 * 1024;

  // ../protocol/dist/securityNotice.js
  var SECURITY_NOTICE_MAX_WINDOW_MS = 30 * 24 * 36e5;

  // ../protocol/dist/adapterAttestation.js
  var HYBRID_PUB_HEX_LEN = HYBRID_SIG_PUBLIC_KEY_LEN * 2;

  // ../protocol/dist/assurancePolicyCarry.js
  var CARRY_KEYS = ["account", "fromAccount", "fromGeneration", "fromHeadDigest", "fromScopeId", "generation", "issuedAt", "profile", "renameOrderDigest", "scope", "signerKeyId", "signerKind", "suite"].join(",");

  // ../protocol/dist/strictJson.js
  function hasDuplicateMember(text) {
    const stack = [];
    let expectKey = false;
    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      if (ch === '"') {
        let j = i + 1;
        while (text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
        const top = stack[stack.length - 1];
        if (expectKey && top) {
          const key = JSON.parse(text.slice(i, j + 1));
          if (top.has(key)) return true;
          top.add(key);
          expectKey = false;
        }
        i = j;
      } else if (ch === "{") {
        stack.push(/* @__PURE__ */new Set());
        expectKey = true;
      } else if (ch === "[") {
        stack.push(null);
        expectKey = false;
      } else if (ch === "}" || ch === "]") {
        stack.pop();
        expectKey = false;
      } else if (ch === ",") {
        expectKey = stack[stack.length - 1] instanceof Set;
      }
    }
    return false;
  }
  function parseJsonStrict(text) {
    const v = JSON.parse(text);
    if (hasDuplicateMember(text)) throw new SyntaxError("duplicate JSON member");
    return v;
  }

  // ../protocol/dist/webEnvelope.js
  var WEB_ENVELOPE_MAX_BYTES = 64 * 1024;
  var WEB_ENVELOPE_MAX_BODY_BYTES = 24 * 1024;
  var enc7 = new TextEncoder();
  var B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  var B64_CODES = Uint8Array.from(B64, c => c.charCodeAt(0));
  var ASCII = new TextDecoder();
  var B64_INDEX = (() => {
    const t = new Uint8Array(128);
    for (let i = 0; i < B64.length; i++) t[B64.charCodeAt(i)] = i;
    return t;
  })();
  var PLAIN = /^[\x20\x21\x23-\x5b\x5d-\x7e]*$/;
  function jsonString(s) {
    if (PLAIN.test(s)) return `"${s}"`;
    let out = '"';
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c >= 55296 && c <= 56319) {
        const d = s.charCodeAt(i + 1);
        if (!(d >= 56320 && d <= 57343)) throw new Error("canonical JSON: lone surrogate");
        out += s[i] + s[i + 1];
        i++;
        continue;
      }
      if (c >= 56320 && c <= 57343) throw new Error("canonical JSON: lone surrogate");
      if (c === 34) out += '\\"';else if (c === 92) out += "\\\\";else if (c === 8) out += "\\b";else if (c === 12) out += "\\f";else if (c === 10) out += "\\n";else if (c === 13) out += "\\r";else if (c === 9) out += "\\t";else if (c < 32) out += "\\u" + c.toString(16).padStart(4, "0");else out += s[i];
    }
    return out + '"';
  }
  function canonicalJson(v) {
    if (v === null) return "null";
    if (v === true) return "true";
    if (v === false) return "false";
    if (typeof v === "number") {
      if (!Number.isSafeInteger(v) || Object.is(v, -0)) throw new Error("canonical JSON: only safe integers");
      return String(v);
    }
    if (typeof v === "string") return jsonString(v);
    if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
    if (typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype) {
      const o = v;
      const keys = Object.keys(o).filter(k => o[k] !== void 0).sort();
      return "{" + keys.map(k => jsonString(k) + ":" + canonicalJson(o[k])).join(",") + "}";
    }
    throw new Error("canonical JSON: unsupported value");
  }

  // ../protocol/dist/credential.js
  var TAG_CREDENTIAL_ID = "flagship/credential-id/v1";
  var TAG_CREDENTIAL_RECORD = "flagship/credential-record/v1";
  var CREDENTIAL_KINDS = ["phone", "watch", "browser", "key-surface", "share"];
  var CUSTODY_ORDER = ["software", "hardware-wrapped", "hardware"];
  var ADMIN_KINDS = ["phone", "key-surface"];
  var CREDENTIAL_ED_PUB_LEN = 32;
  var CREDENTIAL_MLDSA_PUB_LEN = 1952;
  var CREDENTIAL_ED_SIG_LEN = 64;
  var CREDENTIAL_MLDSA_SIG_LEN = 3309;
  var CREDENTIAL_ID_LEN = 32;
  var enc8 = new TextEncoder();
  var hex2 = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
  var HEX2 = /^(?:[0-9a-f]{2})*$/;
  function unhex(s) {
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(s.slice(i * 2, i * 2 + 2), 16);
    return out;
  }
  function isHex(s, bytes) {
    return typeof s === "string" && s.length === bytes * 2 && HEX2.test(s);
  }
  function concat3(...parts) {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let o = 0;
    for (const p of parts) {
      out.set(p, o);
      o += p.length;
    }
    return out;
  }
  var asBytes2 = b => typeof b === "string" ? unhex(b) : b;
  function credentialId(edPub, mldsaPub) {
    const ed2 = asBytes2(edPub);
    const ml = asBytes2(mldsaPub);
    if (ed2.length !== CREDENTIAL_ED_PUB_LEN || ml.length !== CREDENTIAL_MLDSA_PUB_LEN) throw new Error("credentialId: key length");
    return hex2(sha2562(concat3(enc8.encode(TAG_CREDENTIAL_ID), ed2, ml)));
  }
  function recordHash(record) {
    const tag = enc8.encode(TAG_CREDENTIAL_RECORD);
    return hex2(sha2562(concat3(Uint8Array.of(tag.length), tag, enc8.encode(canonicalJson(record)))));
  }
  var BASE_KEYS = ["createdAt", "custody", "edPub", "kemUnlockPub", "kind", "mldsaPub", "v"];
  function isPlainObject(x) {
    return typeof x === "object" && x !== null && !Array.isArray(x) && Object.getPrototypeOf(x) === Object.prototype;
  }
  function parseCredentialRecord(json) {
    let r = json;
    if (typeof json === "string") {
      try {
        r = parseJsonStrict(json);
      } catch {
        return {
          ok: false,
          code: "bad-encoding"
        };
      }
    }
    if (!isPlainObject(r)) return {
      ok: false,
      code: "bad-encoding"
    };
    if (!("v" in r)) return {
      ok: false,
      code: "bad-encoding"
    };
    if (r.v !== 1) return {
      ok: false,
      code: "unsupported-version",
      got: String(r.v)
    };
    if (typeof r.kind !== "string") return {
      ok: false,
      code: "bad-encoding"
    };
    if (!CREDENTIAL_KINDS.includes(r.kind)) return {
      ok: false,
      code: "unsupported-version",
      got: r.kind
    };
    const want = (r.kind === "watch" ? BASE_KEYS : [...BASE_KEYS, "kemBackupPub"]).sort();
    const have = Object.keys(r).sort();
    if (have.length !== want.length || have.some((k, i) => k !== want[i])) return {
      ok: false,
      code: "bad-encoding"
    };
    if (!isHex(r.edPub, CREDENTIAL_ED_PUB_LEN) || !isHex(r.mldsaPub, CREDENTIAL_MLDSA_PUB_LEN)) return {
      ok: false,
      code: "bad-encoding"
    };
    if (!isHex(r.kemUnlockPub, HYBRID_SEAL_PUBLIC_KEY_LEN)) return {
      ok: false,
      code: "bad-encoding"
    };
    if (r.kind !== "watch" && !isHex(r.kemBackupPub, HYBRID_SEAL_PUBLIC_KEY_LEN)) return {
      ok: false,
      code: "bad-encoding"
    };
    if (typeof r.custody !== "string" || !CUSTODY_ORDER.includes(r.custody)) return {
      ok: false,
      code: "bad-encoding"
    };
    if (typeof r.createdAt !== "number" || !Number.isSafeInteger(r.createdAt) || r.createdAt < 0) return {
      ok: false,
      code: "bad-encoding"
    };
    try {
      parseHybridSigPublicKey(concat3(unhex(r.edPub), unhex(r.mldsaPub)));
      parseHybridSealPublicKey(unhex(r.kemUnlockPub));
      if (r.kind !== "watch") {
        parseHybridSealPublicKey(unhex(r.kemBackupPub));
        if (r.kemBackupPub === r.kemUnlockPub) throw new Error("kemUnlockPub equals kemBackupPub (\xA727.1, R-7)");
      }
    } catch {
      return {
        ok: false,
        code: "bad-public-key"
      };
    }
    const record = r;
    return {
      ok: true,
      record,
      credId: credentialId(record.edPub, record.mldsaPub),
      recordHash: recordHash(record)
    };
  }
  var SIG_KEYS = ["cred", "ed", "mldsa"];
  function verifyCredentialSignature(keys, purpose, payload2, sig) {
    const missing = sigMissing(sig);
    if (missing) return missing;
    const s = sig;
    const ed2 = asBytes2(keys.edPub);
    const ml = asBytes2(keys.mldsaPub);
    let pk;
    try {
      pk = parseHybridSigPublicKey(concat3(ed2, ml));
    } catch {
      return "bad-public-key";
    }
    if (s.cred !== credentialId(ed2, ml)) return "signer-unknown";
    return verifyHalves(pk, purpose, payload2, s);
  }
  function sigMissing(sig) {
    if (!isPlainObject(sig)) return "signature-missing";
    if (sig.ed === void 0 || sig.ed === "" || sig.mldsa === void 0 || sig.mldsa === "") return "signature-missing";
    const keys = Object.keys(sig).sort();
    if (keys.length !== SIG_KEYS.length || keys.some((k, i) => k !== SIG_KEYS[i])) return "bad-encoding";
    if (!isHex(sig.cred, CREDENTIAL_ID_LEN) || typeof sig.ed !== "string" || typeof sig.mldsa !== "string") return "bad-encoding";
    if (!isLowerHexText(sig.ed) || !isLowerHexText(sig.mldsa)) return "bad-encoding";
    return null;
  }
  var isLowerHexText = s => /^[0-9a-f]*$/.test(s);
  function verifyHalves(pk, purpose, payload2, s) {
    if (s.ed.length !== CREDENTIAL_ED_SIG_LEN * 2 || s.mldsa.length !== CREDENTIAL_MLDSA_SIG_LEN * 2) return "bad-signature";
    const m = hybridSigMessage(pk, purpose, payload2);
    const edOk = ed25519VerifyStrict(unhex(s.ed), m, pk.subarray(0, CREDENTIAL_ED_PUB_LEN));
    let mlOk = false;
    try {
      mlOk = ml_dsa65.verify(unhex(s.mldsa), m, pk.subarray(CREDENTIAL_ED_PUB_LEN), {
        context: enc8.encode(TAG_HYBRID_SIG_ED25519_MLDSA65_V1)
      });
    } catch {
      mlOk = false;
    }
    if (edOk && mlOk) return "ok";
    return edOk || mlOk ? "mixed-credential" : "bad-signature";
  }

  // ../protocol/dist/commandOps.js
  var COMMAND_WINDOW_R = 6e5;
  var COMMAND_WINDOW_D = 12096e5;
  var sid = {
    t: "sid"
  };
  var ref = {
    t: "ref"
  };
  var h32 = {
    t: "h32"
  };
  var id16 = {
    t: "id16"
  };
  var commit = {
    t: "commit"
  };
  var uint = {
    t: "uint"
  };
  var hosts = {
    t: "hosts"
  };
  var R = COMMAND_WINDOW_R;
  var D2 = COMMAND_WINDOW_D;
  var RANKS = ["member", "manager", "master"];
  var OFFLINE_ACTIONS = ["app-start", "app-stop", "app-restart", "server-restart", "server-shutdown"];
  var BOX_FAMILIES = ["app", "debug", "keys", "members", "server", "share"];
  var COM_FAMILIES = ["com", "members", "wallet"];
  var opAck = families => ({
    family: {
      t: "enum",
      v: families
    },
    ackOpId: id16,
    ackBinding: h32
  });
  var SHARE_DENIED = /* @__PURE__ */new Set(["server.decommission", "server.migrate", "server.self-delete", "server.order", "server.rescue", "server.offline-control", "server.restore", "com.migration-control"]);
  function op(target, permission, window, fresh, payload2, extra = {}) {
    if (target === "com" ? fresh !== "com" : fresh === "com") throw new Error("commandOps: a com op is judged at .com, every other op is F or -");
    const sensitive = fresh === "com" ? extra.sensitive === true : fresh === "F" || extra.sensitive === true;
    return {
      target,
      permission,
      window,
      payload: {
        ...payload2,
        opId: id16
      },
      share: false,
      fresh,
      sensitive,
      ...(extra.routineWhen ? {
        routineWhen: extra.routineWhen
      } : {})
    };
  }
  function shareAllowed(name, spec) {
    if (SHARE_DENIED.has(name)) return false;
    return /^order:(apps|members|lifecycle)/.test(spec.permission) || name === "com.read-token" || name === "com.unlock-wraps-read";
  }
  var UPDATE = {
    release: commit,
    from: commit,
    endorsementDigest: h32
  };
  var HOST_LISTS = {
    ref,
    allow: hosts,
    deny: hosts
  };
  var TABLE = {
    "server.update": op("server", "order:lifecycle", D2, "F", UPDATE),
    "server.decommission": op("server", "order:lifecycle", D2, "F", {
      mode: {
        t: "enum",
        v: ["wipe-now", "after-migrate"]
      },
      "successor?": sid
    }),
    "server.migrate": op("server", "order:lifecycle", D2, "F", {
      target: sid
    }),
    "server.self-delete": op("account", "order:lifecycle", D2, "F", {
      reason: {
        t: "enum",
        v: ["account-delete"]
      }
    }),
    "server.order": op("account", "order:lifecycle", D2, "F", {
      order: {
        t: "sids"
      }
    }),
    "server.power": op("server", "order:lifecycle", R, "F", {
      action: {
        t: "enum",
        v: ["restart", "power-off", "shut-down"]
      }
    }),
    "server.backup-policy": op("server", "order:lifecycle", R, "F", {
      policy: {
        t: "enum",
        v: ["phone", "peer", "cluster", "none"]
      },
      limitBytes: uint,
      vault: {
        t: "bool"
      }
    }),
    "server.backup-now": op("server", "order:lifecycle", R, "-", {}),
    // P29c: `bytes` is the data file's exact size (what the create-time `server-restore` order carried beside its SHA-256),
    // so the box that waits for the backup knows how much to take and accepts that file and no other. `into` says whether the
    // box is a new server made to take a whole server's backup (it waits, and refuses if it already has apps) or a running
    // one a restore-merge plan (§31.4) restores apps into (it only authorizes the key envelope, once).
    "server.restore": op("server", "restore-to:<this sid>", R, "F", {
      archiveId: id16,
      archiveDigest: h32,
      bytes: uint,
      keyEnvelopeDigest: h32,
      into: {
        t: "enum",
        v: ["new-server", "running-server"]
      }
    }),
    // §29.5 R2 (P29c, owner 2026-12-05): rescue is for when `.com` is gone, so it runs on the box's last confirmed head with
    // no fresh receipt (`-`, but sensitive), from an admin device, on the local network. `helloDigest` binds it to one
    // box hello (one connection, one certificate, one nonce).
    "server.rescue": op("server", "admin", R, "-", {
      helloDigest: h32
    }, {
      sensitive: true
    }),
    // The basic offline controls of an open rescue session: each action is its own command, bound to that session's hello.
    "server.offline-control": op("server", "admin", R, "-", {
      helloDigest: h32,
      action: {
        t: "enum",
        v: OFFLINE_ACTIONS
      },
      target: {
        t: "str",
        max: 253
      }
    }, {
      sensitive: true
    }),
    "server.disk-backup-verified": op("server", "admin or restore-unlock", R, "F", {
      keyslotGen: uint,
      manifestDigest: h32
    }),
    // §33.2 step 4 (P27): start or resume this server's part of a UMK rotation; `keyDigest` binds the sealed current disk
    // passphrase riding beside the command (opened by keyd only in its fixed shape).
    "server.umk-migrate": op("server", "admin", R, "F", {
      migrationId: id16,
      toEpoch: uint,
      compromise: {
        t: "bool"
      },
      keyDigest: h32
    }),
    // §33.4 (O-3): start, or decline, the full re-encryption after a compromise rotation's keyslot change.
    "server.reencrypt": op("server", "admin", R, "F", {
      migrationId: id16,
      action: {
        t: "enum",
        v: ["start", "decline"]
      }
    }),
    // P30 (owner decision recorded in pq-suites §29.5 "P30 as built"): the server's front page (which app answers at the
    // server's own address) and a read of one unit's log lines are owner commands too.
    "server.front-page": op("server", "order:apps", R, "F", {
      label: {
        t: "str",
        max: 63
      }
    }),
    "server.journal-read": op("server", "admin", R, "F", {
      unit: {
        t: "str",
        max: 64
      },
      lines: uint
    }),
    "debug.grant": op("server", "order:debug", R, "F", {
      sshPublicKey: {
        t: "str",
        max: 1024
      },
      endsAt: uint
    }),
    "debug.revoke": op("server", "order:debug", R, "-", {
      grantId: id16
    }),
    "app.install": op("server", "order:apps", R, "F", {
      ref,
      manifestDigest: h32
    }),
    "app.uninstall": op("server", "order:apps", R, "F", {
      ref
    }),
    "app.env": op("server", "order:apps", R, "F", {
      ref,
      name: {
        t: "env-name"
      },
      change: {
        t: "enum",
        v: ["set", "unset"]
      },
      "valueHash?": h32
    }),
    "app.copy": op("server", "order:apps", R, "F", {
      ref,
      source: sid
    }),
    "app.egress": op("server", "order:apps", R, "F", HOST_LISTS),
    "app.access-list": op("server", "order:apps", R, "F", {
      ...HOST_LISTS,
      "listDigest?": h32
    }),
    "app.api-key-create": op("server", "order:apps", R, "F", {
      ref,
      keyId: id16,
      scope: {
        t: "enum",
        v: ["read", "write"]
      },
      "label?": {
        t: "str",
        max: 256
      },
      "expiresAt?": uint
    }),
    "app.api-key-revoke": op("server", "order:apps", R, "-", {
      ref,
      keyId: id16
    }),
    "app.db-write": op("server", "order:apps", R, "F", {
      ref,
      statementDigest: h32,
      store: {
        t: "str",
        max: 64
      }
    }),
    "app.chat-approval": op("server", "order:apps", R, "F", {
      ref,
      sender: h32,
      decision: {
        t: "enum",
        v: ["allow", "always", "deny", "revoke"]
      }
    }, {
      routineWhen: {
        field: "decision",
        values: ["deny", "revoke"]
      }
    }),
    "app.gpu-approval": op("server", "order:apps", R, "F", {
      ref,
      device: {
        t: "str",
        max: 64
      },
      decision: {
        t: "enum",
        v: ["allow", "withdraw"]
      }
    }, {
      routineWhen: {
        field: "decision",
        values: ["withdraw"]
      }
    }),
    "members.invite": op("com", "order:members (rank member) / admin (higher)", R, "com", {
      ref,
      server: sid,
      inviteId: id16,
      rank: {
        t: "enum",
        v: RANKS
      },
      bundleDigest: h32
    }, {
      sensitive: true,
      routineWhen: {
        field: "rank",
        values: ["member"]
      }
    }),
    "members.invite-withdraw": op("server", "admin", R, "F", {
      ref,
      inviteId: h32
    }),
    // P30: `target` is the rank target string of the app's access page (`device:<pub>`, `share:<id>`, `aid:<hex>`,
    // `invite:<id>`, `grant:<invite>:<aid>`, appAccessOrders.ts `parseAppRankTarget`), not only a bare digest.
    "members.rank": op("server", "admin", R, "F", {
      ref,
      target: {
        t: "str",
        max: 200
      },
      rank: {
        t: "enum",
        v: [...RANKS, "refused"]
      }
    }),
    "members.access-mode": op("server", "admin", R, "F", {
      ref,
      mode: {
        t: "enum",
        v: ["open", "members"]
      }
    }),
    "members.remove": op("server", "admin", R, "F", {
      ref,
      target: h32
    }),
    "keys.swk-deliver": op("server", "admin", D2, "F", {
      sealedDigest: h32,
      epoch: uint
    }),
    "keys.cgk-deliver": op("account", "admin", D2, "F", {
      sealedDigest: h32,
      epoch: uint
    }),
    "share.update": op("server", "order:lifecycle (share credential)", R, "F", UPDATE),
    "server.op-ack": op("server", "admin", R, "F", opAck(BOX_FAMILIES)),
    // §26.7.2 R2 (Q01 P25): an admin, on a device that re-verified the chain from genesis to `headHash`, clears one held
    // equivocation proof. Sensitive and audited, but column `-`: a held proof makes every `F` op answer `equivocation`,
    // so the way out cannot need freshness. The box clears it only while its own head is `headVersion`/`headHash`.
    "server.equivocation-ack": op("server", "admin", R, "-", {
      proofId: h32,
      headVersion: uint,
      headHash: h32
    }, {
      sensitive: true
    }),
    // P29c: the two admin controls of a migration session at `.com` (`confirm-ready`: the new server holds everything;
    // `abort`: the old server stays). Judged on `.com`'s head like every `com` op; the session is `.com`'s own state.
    "com.migration-control": op("com", "order:lifecycle", R, "com", {
      server: sid,
      action: {
        t: "enum",
        v: ["confirm-ready", "abort"]
      }
    }, {
      sensitive: true
    }),
    "com.read-token": op("com", "any unexpired credential", R, "com", {
      scope: {
        t: "enum",
        v: ["account"]
      }
    }),
    "com.server-create": op("com", "admin", R, "com", {
      name: {
        t: "dns-label"
      },
      authCodeDigest: h32
    }, {
      sensitive: true
    }),
    "com.rck-register": op("com", "admin", R, "com", {
      server: sid,
      rckPub: {
        t: "hex32b"
      }
    }, {
      sensitive: true
    }),
    "com.lock-clear": op("com", "admin", R, "com", {
      reason: {
        t: "str",
        max: 64
      }
    }, {
      sensitive: true
    }),
    "com.voici-name": op("com", "order:apps", R, "com", {
      name: {
        t: "str",
        max: 63
      },
      change: {
        t: "enum",
        v: ["claim", "release", "dibs-start", "dibs-verify"]
      },
      ref,
      "claimNonce?": h32
    }),
    "com.recovery-totp": op("com", "admin", R, "com", {
      enabled: {
        t: "bool"
      },
      "secretDigest?": h32
    }, {
      sensitive: true
    }),
    "com.assurance-connector": op("com", "admin", R, "com", {
      scope: {
        t: "object"
      }
    }, {
      sensitive: true
    }),
    "com.lease-deposit": op("com", "lease:<server>", R, "com", {
      server: sid,
      leaseId: id16,
      sealedDigest: h32,
      expiresAt: uint,
      maxUses: uint
    }),
    "com.unlock-wraps-read": op("com", "unlock:<server> or lease:<server>", R, "com", {
      server: sid
    }),
    // Owner (2026-12-05): the paid rename stays `order:lifecycle` and sensitive, judged on `.com`'s current head.
    "com.account-rename": op("com", "order:lifecycle", R, "com", {
      from: {
        t: "str",
        max: 63
      },
      to: {
        t: "str",
        max: 63
      }
    }, {
      sensitive: true
    }),
    // Q01 P15: the account's display name (sealed under the directory key's profile key), as sensitive as a rename.
    "com.profile-write": op("com", "order:lifecycle", R, "com", {
      revision: uint,
      keyVersion: uint,
      profileDigest: h32
    }, {
      sensitive: true
    }),
    // Q01 P15: a credential keeps its own sealed device name (§28.1.1) at .com; the entry's label, if any, wins.
    "com.device-label": op("com", "use:directory", R, "com", {
      labelDigest: h32
    }),
    // Q01 P15: a credential registers or drops its own push token (any unexpired credential, for itself only).
    "com.push-token": op("com", "any unexpired credential", R, "com", {
      change: {
        t: "enum",
        v: ["register", "revoke"]
      },
      platform: {
        t: "enum",
        v: ["apns", "fcm", "webpush", "unifiedpush"]
      },
      tokenDigest: h32,
      "pushKey?": {
        t: "push-key"
      }
    }),
    "wallet.reissue": op("com", "wallet", R, "com", {
      nullifierSetDigest: h32,
      blindedDigest: h32
    }),
    "com.op-ack": op("com", "admin", R, "com", opAck(COM_FAMILIES), {
      sensitive: true
    })
  };
  for (const [name, spec] of Object.entries(TABLE)) spec.share = shareAllowed(name, spec);
  for (const [want, targets] of [[BOX_FAMILIES, ["server", "account"]], [COM_FAMILIES, ["com"]]]) {
    const got = [...new Set(Object.entries(TABLE).filter(([, s]) => targets.includes(s.target)).map(([n]) => n.slice(0, n.indexOf("."))))].sort();
    if (got.join() !== want.join()) throw new Error(`commandOps: the op-ack families must be ${got.join()}`);
  }
  var OPS = Object.freeze(TABLE);

  // ../protocol/dist/command.js
  var MAX_TIME = Number.MAX_SAFE_INTEGER;
  var enc9 = new TextEncoder();
  var HOST_LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
  var HOST_RE2 = new RegExp(`^(?:\\*\\.)?${HOST_LABEL}(?:\\.${HOST_LABEL})+$`);

  // ../protocol/dist/accountKeyRotation.js
  var enc10 = new TextEncoder();

  // ../protocol/dist/pqSession.js
  var PQ_SESSION_MAX_SKEW_MS = 5 * 60 * 1e3;
  var PQ_SESSION_MAX_RECORD = 16 * 1024 * 1024;
  var PQ_SESSION_IDLE_MS = 15 * 60 * 1e3;
  var PQ_SESSION_MAX_LIFETIME_MS = 12 * 3600 * 1e3;

  // ../protocol/dist/bootUnlockV2.js
  var enc11 = new TextEncoder();
  var MLDSA_PK_HEX = 1952 * 2;
  var KEM_PK_HEX2 = 1216 * 2;

  // ../protocol/dist/diskBackupManifest.js
  var enc12 = new TextEncoder();

  // ../protocol/dist/accountIrkPq.js
  var enc13 = new TextEncoder();

  // ../protocol/dist/deviceRevocationList.js
  var REVOCATION_LIST_MAX_AGE_MS = 7 * 24 * 60 * 6e4;
  var REVOCATION_LIST_SKEW_MS = 5 * 6e4;

  // ../protocol/dist/servingAuthority.js
  var GRACE_MS = {
    "7d": 7 * 864e5,
    "30d": 30 * 864e5
  };
  var RENEWAL_DELEGATION_MAX_MS = 30 * 864e5;
  var SERVING_CLOCK_SKEW_MS = 5 * 6e4;

  // ../protocol/dist/phoneRoute.js
  var PHONE_CERT_RENEW_BEFORE_MS = 30 * 864e5;
  var PHONE_CERT_RETRY_AFTER_MS = 6 * 36e5;
  var PHONE_DELIVER_MAX_BYTES = 64 * 1024;

  // ../protocol/dist/relayMesh.js
  var MIN = 6e4;
  var HOUR = 60 * MIN;
  var DAY = 24 * HOUR;
  var ATTACH_TTL_MS = 30 * MIN;
  var ATTACH_RENEW_MS = 10 * MIN;
  var LEGACY_TTL_MS = 3 * MIN;
  var MESH_TOMBSTONE_KEEP_MS = 60 * MIN;
  var MESH_PEER_MAX_QUEUED_BYTES = 64 * 1024 * 1024;
  var MESH_PEER_CUT_MS = 10 * MIN;
  var MESH_KNOWN_ADDRESS_TTL_MS = 24 * 60 * MIN;
  var MESH_CONTROL_MAX_BYTES = 1024 * 1024;
  var MESH_STREAM_INITIAL_WINDOW = 256 * 1024;
  var HEAD_CLOSE_ALL_MS = 10 * MIN;
  var DIRECTORY_TTL_MS = 7 * DAY;
  var RELAY_BLESSING_TTL_MS = 30 * DAY;
  var RELAY_BLESSING_REFRESH_MS = 24 * HOUR;
  var REBALANCE_JITTER_MS = 10 * MIN;
  var REBALANCE_MIN_BYTES = 64 * 1024 * 1024;
  var REBALANCE_CLIENT_BYTES_CAP = 8 * 1024 * 1024;
  var ACCOUNT_MOVE_TTL_MS = 10 * MIN;
  var ACCOUNT_MOVE_MIN_INTERVAL_MS = 6 * HOUR;
  var MOVE_HINT_TTL_MS = 10 * MIN;
  var MOVE_LOCALITY_MIN_MS = 6 * HOUR;
  var MOVE_COLOCATE_MIN_MS = 10 * MIN;
  var PHONE_GENERATION_MAX = 2 ** 40;
  var RELAY_LOG_ZERO_TIP = "0".repeat(64);
  var te8 = new TextEncoder();

  // ../protocol/dist/voiciLinkSites.json
  var voiciLinkSites_default = [{
    id: "github",
    hosts: ["github.com"],
    label: "GitHub"
  }, {
    id: "gitlab",
    hosts: ["gitlab.com"],
    label: "GitLab"
  }, {
    id: "codeberg",
    hosts: ["codeberg.org"],
    label: "Codeberg"
  }, {
    id: "mastodon",
    hosts: ["mastodon.social", "mastodon.online"],
    label: "Mastodon"
  }, {
    id: "bluesky",
    hosts: ["bsky.app"],
    label: "Bluesky"
  }, {
    id: "linkedin",
    hosts: ["linkedin.com"],
    label: "LinkedIn"
  }, {
    id: "instagram",
    hosts: ["instagram.com"],
    label: "Instagram"
  }, {
    id: "youtube",
    hosts: ["youtube.com", "youtu.be"],
    label: "YouTube"
  }, {
    id: "tiktok",
    hosts: ["tiktok.com"],
    label: "TikTok"
  }, {
    id: "x",
    hosts: ["x.com", "twitter.com"],
    label: "X"
  }, {
    id: "threads",
    hosts: ["threads.net", "threads.com"],
    label: "Threads"
  }, {
    id: "facebook",
    hosts: ["facebook.com", "fb.com"],
    label: "Facebook"
  }, {
    id: "twitch",
    hosts: ["twitch.tv"],
    label: "Twitch"
  }, {
    id: "substack",
    hosts: ["substack.com"],
    label: "Substack"
  }, {
    id: "medium",
    hosts: ["medium.com"],
    label: "Medium"
  }, {
    id: "patreon",
    hosts: ["patreon.com"],
    label: "Patreon"
  }, {
    id: "kofi",
    hosts: ["ko-fi.com"],
    label: "Ko-fi"
  }, {
    id: "buymeacoffee",
    hosts: ["buymeacoffee.com"],
    label: "Buy Me a Coffee"
  }, {
    id: "spotify",
    hosts: ["open.spotify.com", "spotify.com"],
    label: "Spotify"
  }, {
    id: "soundcloud",
    hosts: ["soundcloud.com"],
    label: "SoundCloud"
  }, {
    id: "bandcamp",
    hosts: ["bandcamp.com"],
    label: "Bandcamp"
  }, {
    id: "applemusic",
    hosts: ["music.apple.com"],
    label: "Apple Music"
  }, {
    id: "behance",
    hosts: ["behance.net"],
    label: "Behance"
  }, {
    id: "dribbble",
    hosts: ["dribbble.com"],
    label: "Dribbble"
  }, {
    id: "stackoverflow",
    hosts: ["stackoverflow.com"],
    label: "Stack Overflow"
  }, {
    id: "reddit",
    hosts: ["reddit.com"],
    label: "Reddit"
  }, {
    id: "discord",
    hosts: ["discord.gg", "discord.com"],
    label: "Discord"
  }, {
    id: "telegram",
    hosts: ["t.me", "telegram.me"],
    label: "Telegram"
  }, {
    id: "signal",
    hosts: ["signal.me", "signal.group"],
    label: "Signal"
  }, {
    id: "whatsapp",
    hosts: ["wa.me", "whatsapp.com"],
    label: "WhatsApp"
  }, {
    id: "pinterest",
    hosts: ["pinterest.com"],
    label: "Pinterest"
  }, {
    id: "tumblr",
    hosts: ["tumblr.com"],
    label: "Tumblr"
  }, {
    id: "flickr",
    hosts: ["flickr.com"],
    label: "Flickr"
  }, {
    id: "vimeo",
    hosts: ["vimeo.com"],
    label: "Vimeo"
  }, {
    id: "etsy",
    hosts: ["etsy.com"],
    label: "Etsy"
  }, {
    id: "goodreads",
    hosts: ["goodreads.com"],
    label: "Goodreads"
  }, {
    id: "letterboxd",
    hosts: ["letterboxd.com"],
    label: "Letterboxd"
  }, {
    id: "strava",
    hosts: ["strava.com"],
    label: "Strava"
  }, {
    id: "orcid",
    hosts: ["orcid.org"],
    label: "ORCID"
  }, {
    id: "keybase",
    hosts: ["keybase.io"],
    label: "Keybase"
  }, {
    id: "flagship",
    hosts: ["flagship.services", "voi.ci"],
    label: "Flagship"
  }, {
    id: "email",
    hosts: [],
    label: "Email"
  }];

  // ../protocol/dist/voiciText.js
  var LABEL3 = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
  var HOST = `${LABEL3}(?:\\.${LABEL3})+`;
  var PATH_CHARS = "A-Za-z0-9\\-._~/?#\\[\\]@!$&'()*+,;=%";
  var HTTPS_URL = new RegExp(`^https://(${HOST})(?::([0-9]{1,5}))?([/?#][${PATH_CHARS}]*)?$`);
  var SCAN = new RegExp(`https://(${HOST})([/?#][${PATH_CHARS}]*)?`, "gi");
  var VOICI_LINK_SITES = voiciLinkSites_default;

  // ../protocol/dist/messagesAttestation.js
  var MESSAGES_ATTESTATION_TTL_MS = 30 * 864e5;
  var MESSAGES_ATTESTATION_RENEW_GRACE_MS = 7 * 864e5;
  var MESSAGES_ATTESTATION_REQUEST_SKEW_MS = 10 * 6e4;

  // ../protocol/dist/voiciPage.js
  var VOICI_FIRST_PUBLISH = Object.freeze({
    acceptsMessages: 1,
    acceptsCalls: 1,
    callsFrom: "signed-in"
  });
  var VOICI_PROFILE_MAX_BYTES = 16 * 1024;
  var VOICI_CHUNK_MAX_BYTES = 256 * 1024;
  var VOICI_AVATAR_MAX_BYTES = 150 * 1024;
  var VOICI_CARD_IMAGE_MAX_BYTES = 40 * 1024;
  var VOICI_SHARE_IMAGE_MAX_BYTES = 256 * 1024;
  var VOICI_INDEX_MAX_BYTES = 300 * 1024;
  var VOICI_INDEX_SKEW_MS = 10 * 6e4;
  var SITE_IDS = new Set(VOICI_LINK_SITES.map(s => s.id));
  var INDEX_KEYS = ["kind", "version", "username", "pageId", "seq", "issuedAt", "acceptsMessages", "inboxEpoch", "inboxPub", "ownerSignPub", "pieces", "signerKind", "signerPub", "signature"];
  var INDEX_KEYS_V2 = [...INDEX_KEYS, "acceptsCalls", "callsFrom"];

  // ../protocol/dist/voiciConversation.js
  var VOICI_CONV_SKEW_MS = 10 * 6e4;
  var te9 = new TextEncoder();

  // ../protocol/dist/voiciMessages.js
  var VOICI_SEND_SKEW_MS = 10 * 6e4;
  var VOICI_DRAFT_MAX_ENVELOPE_BYTES = 1024 * 1024;
  var VOICI_DRAFT_MAX_BODY_BYTES = 960 * 1024;
  var VOICI_DRAFT_MAX_IMAGE_BYTES = 150 * 1024;
  var VOICI_STATE_MAX_BYTES = 256 * 1024;
  var VOICI_FORGET_KEEP_MS = 30 * 864e5;

  // ../protocol/dist/voiciComments.js
  var VOICI_COMMENT_MAX_BODY_BYTES = 4 * 1024;

  // ../protocol/dist/voiciCallModes.js
  var VOICI_CALL_POW_TTL_MS = 2 * 6e4;
  var VOICI_RING_BACK_TTL_MS = 90 * 864e5;
  var te10 = new TextEncoder();

  // ../protocol/dist/voiciCalls.js
  var VOICI_CALL_SKEW_MS = 10 * 6e4;
  var VOICI_CALL_MAX_MS = 60 * 6e4;
  var VOICI_CALL_RECEIPT_TTL_MS = VOICI_CALL_MAX_MS + 5 * 6e4;
  var VOICI_CALL_MAX_SDP_BYTES = 16 * 1024;
  var VOICI_CALL_MAX_REQUEST_BYTES = 40 * 1024;
  var VOICI_CALL_FRAME_PLAINTEXT = 64;
  var VOICI_CALL_FRAME_MAX = VOICI_CALL_FRAME_PLAINTEXT - 1;
  var VOICI_CALL_SEALED_FRAME = 8 + VOICI_CALL_FRAME_PLAINTEXT + 16;
  var VOICI_CALL_MAX_CTR = 2 ** 32;
  var VOICI_CALL_VIDEO_BUCKETS = Array.from({
    length: 11
  }, (_, i) => 1024 * 2 ** i);
  var te11 = new TextEncoder();
  var VIDEO_OVERHEAD = 8 + 4 + 16;
  var VOICI_CALL_HANDOFF_TTL_MS = 5 * 6e4;
  var VOICI_CALL_HANDOFF_SESSION_MS = 10 * 6e4;

  // ../protocol/dist/voiciCallSettings.js
  var VOICI_CALL_SETTINGS_MAX_BYTES = 4 * 1024;
  var te12 = new TextEncoder();

  // ../protocol/dist/planAttestation.js
  var PLAN_ATTESTATION_TTL_MS = 26 * 60 * 6e4;

  // ../protocol/dist/featureRights.js
  var FEATURE_CAPABILITIES = {
    "egress.monthly-bytes": {
      type: "limit",
      unit: "bytes/month",
      subjects: ["account"]
    },
    "egress.monthly-bytes-per-seat": {
      type: "limit",
      unit: "bytes/month/seat",
      subjects: ["org"]
    },
    "ai.monthly-tokens": {
      type: "limit",
      unit: "tokens/month",
      subjects: ["account"]
    },
    "sync.apps": {
      type: "limit",
      unit: "apps",
      subjects: ["account", "org"]
    },
    "cluster-backup.servers": {
      type: "limit",
      unit: "servers",
      subjects: ["account", "org"]
    },
    "custom-domains.count": {
      type: "limit",
      unit: "domains",
      subjects: ["account"]
    },
    "co-manager.shares": {
      type: "limit",
      unit: "shares",
      subjects: ["account"]
    },
    "access-lists.per-server": {
      type: "flag",
      unit: "on",
      subjects: ["account"]
    },
    "outbound-proxy": {
      type: "flag",
      unit: "on",
      subjects: ["account"]
    },
    "vault.included-blocks": {
      type: "limit",
      unit: "blocks/month",
      subjects: ["account"]
    },
    "voici.names": {
      type: "limit",
      unit: "names",
      subjects: ["account"]
    },
    "voici.name-claims": {
      type: "limit",
      unit: "claims/30 days",
      subjects: ["account"]
    },
    "org.directory-connectors": {
      type: "flag",
      unit: "on",
      subjects: ["org"]
    },
    "org.seats": {
      type: "limit",
      unit: "seats",
      subjects: ["org"],
      derived: true
    }
  };
  var CAPABILITY_IDS = Object.keys(FEATURE_CAPABILITIES).sort();
  var GIB = 1024 * 1024 * 1024;
  var SEED_RIGHTS_POLICY = {
    v: 1,
    plans: {
      free: {
        "access-lists.per-server": false,
        "ai.monthly-tokens": 1e6,
        "cluster-backup.servers": 0,
        "co-manager.shares": 5,
        "custom-domains.count": 0,
        "egress.monthly-bytes": 25 * GIB,
        "outbound-proxy": false,
        "sync.apps": 0,
        "vault.included-blocks": 0,
        "voici.name-claims": 10,
        "voici.names": 5
      },
      pro: {
        "access-lists.per-server": true,
        "ai.monthly-tokens": 5e6,
        "cluster-backup.servers": 3,
        "co-manager.shares": 10,
        "custom-domains.count": 1,
        "egress.monthly-bytes": 250 * GIB,
        "outbound-proxy": true,
        "sync.apps": 1,
        "vault.included-blocks": 1,
        "voici.name-claims": 100,
        "voici.names": 25
      },
      "pro-max": {
        "access-lists.per-server": true,
        "ai.monthly-tokens": 2e7,
        "cluster-backup.servers": "unlimited",
        "co-manager.shares": 25,
        "custom-domains.count": "unlimited",
        "egress.monthly-bytes": 500 * GIB,
        "outbound-proxy": true,
        "sync.apps": "unlimited",
        "vault.included-blocks": 4,
        "voici.name-claims": 500,
        "voici.names": 100
      },
      business: {
        "cluster-backup.servers": 0,
        "egress.monthly-bytes-per-seat": 100 * GIB,
        "org.directory-connectors": true,
        "sync.apps": "unlimited"
      }
    }
  };
  var RIGHTS_POLICY_REVISION_2 = {
    v: 1,
    plans: {
      ...SEED_RIGHTS_POLICY.plans,
      business: {
        ...SEED_RIGHTS_POLICY.plans.business,
        "cluster-backup.servers": "unlimited"
      }
    }
  };

  // ../protocol/dist/featureRightsDocument.js
  var FEATURE_RIGHTS_TTL_MS = 26 * 60 * 6e4;
  var FEATURE_RIGHTS_MAX_TTL_MS = 27 * 60 * 6e4;
  var FEATURE_RIGHTS_RUNNING_AFTER_PAID_MS = 7 * 864e5;

  // ../protocol/dist/voucher.js
  var te13 = new TextEncoder();

  // ../protocol/dist/voucherWallet.js
  var VOUCHER_WALLET_MAX_BYTES = 512 * 1024;
  var te14 = new TextEncoder();

  // ../protocol/dist/voucherRails.js
  var te15 = new TextEncoder();

  // ../protocol/dist/orgWallet.js
  var ORG_WALLET_MAX_BYTES = 4 * 1024 * 1024;
  var te16 = new TextEncoder();

  // ../protocol/dist/voucherBatch.js
  var te17 = new TextEncoder();

  // ../protocol/dist/voucherLink.js
  var te18 = new TextEncoder();

  // ../protocol/dist/coManagerCap.js
  var CO_MANAGER_CAPS = Object.freeze({
    free: 5,
    hobby: 10,
    maker: 25,
    enterprise: null
  });

  // ../protocol/dist/boxClaim.js
  var BOX_CLAIM_ADVERTISE_MS = 10 * 6e4;
  var BOX_CLAIM_RESET_WINDOW_MS = 10 * 6e4;
  var BOX_CLAIM_GRANT_MS = 2 * 6e4;
  var BOX_SETUP_CODE_TTL_MS = 24 * 36e5;
  var BOX_CLAIM_MAX_RECORD = 256 * 1024;
  var BOX_CLAIM_MAX_MESSAGE = BOX_CLAIM_MAX_RECORD + 1024;

  // ../protocol/dist/boxRelease.js
  var BOX_RELEASE_MAX_SKEW_MS = 10 * 6e4;

  // ../protocol/dist/orgAuthority.js
  var HOUR2 = 36e5;
  var DAY2 = 24 * HOUR2;
  var ORG_FREEZE_MAX_MS = 72 * HOUR2;
  var ORG_FREEZE_COOLDOWN_MS = 7 * DAY2;
  var ORG_FOUNDER_NOTICE_MS = 7 * DAY2;
  var ORG_RECOVERY_NOTICE_MS = 14 * DAY2;
  var ORG_PREVIOUS_OAR_GRACE_MS = 24 * HOUR2;
  var ORG_APPROVAL_MAX_LIFETIME_MS = 7 * DAY2;
  var ORG_GRANT_MAX_LIFETIME_MS = 400 * DAY2;
  var ORG_INVITE_MAX_LIFETIME_MS = 14 * DAY2;
  var ORG_MAX_SKEW_MS = 5 * 60 * 1e3;
  var ORG_GENESIS_PREV = "0".repeat(64);
  var STRICT = {
    scope: {
      kind: "installation",
      id: "org"
    },
    profile: "strict",
    rollout: "enforced",
    generation: 1,
    headDigest: "0".repeat(128),
    enforcedEver: true
  };
  var INVITE_KEY_PUB = new RegExp(`^[0-9a-f]{${2 * HYBRID_SIG_PUBLIC_KEY_LEN}}$`);

  // ../protocol/dist/orgPage.js
  var ORG_PAGE_CONTENT_MAX_BYTES = 256 * 1024;

  // ../protocol/dist/orgServers.js
  var ORG_SERVER_CODE_MAX_MS = 24 * 36e5;

  // ../protocol/dist/orgKeyRing.js
  var ORG_KEY_MAX_SEALED_HEX = 2 * 4096;
  var ORG_KEY_GENESIS_PREV = "0".repeat(64);
  var ORG_MAX_SKEW_MS2 = 5 * 60 * 1e3;
  var STRICT2 = {
    scope: {
      kind: "installation",
      id: "org"
    },
    profile: "strict",
    rollout: "enforced",
    generation: 1,
    headDigest: "0".repeat(128),
    enforcedEver: true
  };

  // ../protocol/dist/orgAudit.js
  var ORG_LOG_GENESIS = "0".repeat(64);

  // ../protocol/dist/orgConnector.js
  var ORG_PROPOSAL_MAX_SEALED_HEX = 2 * 16384;
  var MAX_SKEW_MS = 5 * 60 * 1e3;
  var ZERO64 = "0".repeat(64);
  var ORG_CONNECTOR_REAPPROVAL_GRACE_MS = 7 * 24 * 36e5;

  // ../protocol/dist/overlayPunch.js
  var OVERLAY_QUIC_KEY_MAX_TTL_MS = 24 * 60 * 6e4;
  var OVERLAY_PUNCH_MAGIC = Uint8Array.of(0, 70, 83, 80, 85, 78, 67, 72);
  var SKEW_MS = 5 * 6e4;

  // ../protocol/dist/vault.js
  var VAULT_PAD_BYTES = 64 * 1024 * 1024;
  var VAULT_REQUEST_SKEW_MS = 5 * 6e4;
  var HYBRID_PUB_HEX = HYBRID_SIG_PUBLIC_KEY_LEN * 2;
  var HEXKEY = new RegExp(`^(?:[0-9a-f]{64}|[0-9a-f]{${HYBRID_PUB_HEX}})$`);

  // ../protocol/dist/clusterBackup.js
  var CLUSTER_CHUNK_BYTES = 8 * 1024 * 1024;
  var CLUSTER_FRAME_SKEW_MS = 5 * 6e4;

  // ../protocol/dist/authState.js
  var ZERO_HASH = "0".repeat(64);
  var AUTH_CAPS = {
    credentials: 128,
    people: 64,
    servers: 64,
    permissions: 64,
    records: 16,
    sigs: 3,
    slots: 16,
    bodyBytes: 256 * 1024
  };
  var enc14 = new TextEncoder();

  // ../protocol/dist/headReceipt.js
  var RECEIPT_KEY_MAX_SPAN_MS = 90 * 864e5;
  var enc15 = new TextEncoder();

  // ../protocol/dist/accessExecutionReceipt.js
  var encoder2 = new TextEncoder();

  // ../protocol/dist/bootUnlockV3.js
  var REQUEST_LIFETIME_MS = 6 * 36e5;
  var enc16 = new TextEncoder();

  // ../protocol/dist/qrPipeV3.js
  var QR_FRAME_MAX = 512 * 1024;
  var QR_COUNTER_MAX = (1n << 64n) - 1n;
  var enc17 = new TextEncoder();
  var dec = new TextDecoder("utf-8", {
    fatal: true
  });
  var QR_ABORT_FRAME = Object.freeze({
    t: "abort"
  });

  // ../protocol/dist/enrolmentV3.js
  var enc18 = new TextEncoder();

  // ../protocol/dist/recoveryRecordV4.js
  var RECOVERY_ARGON2 = Object.freeze({
    m: 46 * 1024,
    t: 3,
    p: 1,
    dkLen: 32
  });
  var ZERO32 = "0".repeat(64);
  var te19 = new TextEncoder();
  var HEX3 = n => new RegExp(`^[0-9a-f]{${n * 2}}$`);
  var ID16 = HEX3(16);
  var H32 = HEX3(32);
  var PLAIN_KEYS = ["accountId", "escrowKemSeed", "genesisHash", "head", "personId", "raEdSeed", "raMldsaXi", "v"].join(",");
  var RECOVERY_ANCHOR_EMPTY = Object.freeze({
    genesisHash: ZERO32,
    head: Object.freeze({
      version: 0,
      stateHash: ZERO32
    })
  });

  // ../protocol/dist/subRoots.js
  var SUB_ROOT_PERMISSION = Object.freeze({
    "directory-key": "use:directory",
    "household-key": "use:household",
    "thread-seed-root": "use:calls",
    "vault-root": "use:vault",
    "visitor-root": "use:apps",
    wallet: "wallet"
  });
  var enc19 = new TextEncoder();
  var dec2 = new TextDecoder("utf-8", {
    fatal: true
  });

  // ../protocol/dist/serverJoin.js
  var enc20 = new TextEncoder();

  // ../protocol/dist/recipeAuthPin.js
  var TAG_RECIPE_AUTH_PIN = "flagship/recipe-auth-pin/v1";
  var HEX4 = (s, bytes) => typeof s === "string" && s.length === bytes * 2 && /^[0-9a-f]+$/.test(s);
  function parseRecipeAuthPin(x) {
    if (!x || typeof x !== "object" || Array.isArray(x)) return "bad-encoding";
    const p = x;
    if (p.v !== 1) return "unsupported-version";
    const ints = [p.headVersion, p.issuedAt].every(n => Number.isSafeInteger(n) && n >= 1);
    if (!ints || !HEX4(p.accountId, 16) || !HEX4(p.genesisHash, 32) || !HEX4(p.headHash, 32) || !HEX4(p.joinKeyId, 32) || typeof p.serverDomain !== "string" || !p.serverDomain || typeof p.serial !== "string" || !p.serial || p.blobDigest !== void 0 && !HEX4(p.blobDigest, 32) || !p.sig || typeof p.sig !== "object") {
      return "bad-encoding";
    }
    return p;
  }

  // ../protocol/dist/recipeTrust.js
  var TAG_RECIPE_ACCOUNT = "flagship/recipe-account/v1";
  var TAG_RECIPE_DELEGATION = "flagship/recipe-signer-delegation/v1";
  var RECIPE_DELEGATION_SCOPE = "recipe-sign";
  var RECIPE_ACCOUNT_MAX_MS = 864e5;
  var SKEW_MS2 = 3e5;
  var payload = o => new TextEncoder().encode(canonicalJson(o));
  var accountMessage = body => new TextEncoder().encode(`${TAG_RECIPE_ACCOUNT}|${canonicalJson(body)}`);
  function verifyRecipeTrust(input) {
    try {
      return check(input);
    } catch {
      return {
        ok: false,
        reason: "bad-encoding"
      };
    }
  }
  function check({
    trust,
    authPin,
    blob,
    now,
    expected,
    pins
  }) {
    const no = reason => ({
      ok: false,
      reason
    });
    if (!trust || typeof trust !== "object") return no("trust-missing");
    const t = trust;
    if (t.v !== 1 || !Array.isArray(t.mandates) || !t.lease || !t.account || !t.delegation) return no("bad-encoding");
    const mandateHash = pins?.mandateHash ?? MAINTAINER_PINNED_MANDATE_HASH;
    const leasePin = pins?.caLeasePq ?? CA_LEASE_PQ_PIN;
    if (!mandateHash || !caLeasePqPinConfigured(leasePin)) return no("root");
    const chain = verifyMandateChainFromPin(mandateHash, t.mandates);
    if (chain.validMandates.length === 0) return no("root");
    const leases = gateCaLeasesPq([t.lease], t.leasePq, {
      pin: {
        ...leasePin,
        legacyLeases: []
      },
      now
    }).accepted;
    const caKeys = authorizedCaKeys(leases, chain, new Date(now));
    if (caKeys.length === 0) return no("ca-lease");
    const {
      signature,
      caPq,
      ...account
    } = t.account;
    const ca = verifyCaHybridArtifact({
      message: accountMessage(account),
      purpose: TAG_RECIPE_ACCOUNT,
      signatureHex: signature,
      caPq,
      authorizedCaKeys: caKeys,
      holderBindings: t.leasePq?.bindings ?? [],
      now,
      pin: leasePin
    });
    if (!ca.ok) return no("ca-signature");
    if (account.v !== 1) return no("bad-encoding");
    if (!(account.issuedAt <= now + SKEW_MS2 && now < account.expiresAt && account.expiresAt - account.issuedAt <= RECIPE_ACCOUNT_MAX_MS)) return no("expired");
    const key = account.accountKey;
    if (credentialId(key.edPub, key.mldsaPub) !== key.id) return no("account-signature");
    const {
      sig: delegationSig,
      ...delegation
    } = t.delegation;
    if (verifyCredentialSignature(key, TAG_RECIPE_DELEGATION, payload(delegation), delegationSig) !== "ok") return no("account-signature");
    if (delegation.v !== 1 || delegation.scope !== RECIPE_DELEGATION_SCOPE || delegation.accountId !== account.accountId || delegation.accountKeyId !== key.id) return no("delegation-scope");
    if (!(delegation.notBefore <= now + SKEW_MS2 && now < delegation.notAfter)) return no("expired");
    const parsed2 = parseCredentialRecord(t.credential);
    if (!parsed2.ok) return no("credential");
    const record = parsed2.record;
    if (!ADMIN_KINDS.includes(record.kind)) return no("credential");
    const credId = credentialId(record.edPub, record.mldsaPub);
    if (credId !== account.credId || credId !== delegation.credId || recordHash(record) !== delegation.recordHash) return no("credential");
    const pin = parseRecipeAuthPin(authPin);
    if (typeof pin === "string") return no("bad-encoding");
    const {
      sig,
      ...pinBody
    } = pin;
    if (verifyCredentialSignature(record, TAG_RECIPE_AUTH_PIN, payload(pinBody), sig) !== "ok") return no("pin-signature");
    if (pin.accountId !== account.accountId || pin.headHash !== account.headHash || pin.headVersion !== account.headVersion) return no("target-mismatch");
    if (!(pin.issuedAt <= now + SKEW_MS2 && now < pin.issuedAt + RECIPE_ACCOUNT_MAX_MS)) return no("expired");
    const domain2 = account.serverDomain;
    if (pin.serverDomain !== domain2 || blob.serverDomain !== domain2 || blob.authCode.serverDomain !== domain2) return no("target-mismatch");
    if (domain2.split(".")[1] !== account.username || blob.username !== account.username || blob.authCode.username !== account.username) return no("target-mismatch");
    if (pin.serial !== account.serial || blob.authCode.serial !== account.serial) return no("target-mismatch");
    if (!(now < blob.authCode.expiresAt)) return no("expired");
    if (pin.blobDigest !== installBlobDigest(blob)) return no("blob-mismatch");
    if (expected?.accountId !== void 0 && expected.accountId !== account.accountId || expected?.accountKeyId !== void 0 && expected.accountKeyId !== key.id || expected?.username !== void 0 && expected.username !== account.username) return no("wrong-account");
    return {
      ok: true,
      accountId: account.accountId,
      username: account.username,
      accountKeyId: key.id,
      serverDomain: domain2
    };
  }

  // ../protocol/dist/umkRotation.js
  var enc21 = new TextEncoder();

  // ../protocol/dist/orgAdmissionCheckpoint.js
  var ZERO = "0".repeat(64);

  // src/installBlobParse.ts
  function hexToBytes6(hex3) {
    if (typeof hex3 !== "string") return null;
    if (hex3.length % 2 !== 0) return null;
    if (!/^[0-9a-fA-F]*$/.test(hex3)) return null;
    const out = new Uint8Array(hex3.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hex3.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }
  function parseInstallBlob(o) {
    const authCode = o.authCode;
    if (!authCode) return null;
    const phonePub = hexToBytes6(o.phoneDelegatedPubKey);
    const authUserSig = hexToBytes6(o.authCodeUserSignature);
    const rckPub = hexToBytes6(o.rckPubKey);
    const userPub = hexToBytes6(authCode.userPubKey);
    const delegated = hexToBytes6(authCode.delegatedPubKey);
    const adminRootRaw = authCode.adminRootPubKey;
    const adminRoot = adminRootRaw === void 0 ? void 0 : hexToBytes6(adminRootRaw);
    if (!phonePub || !authUserSig || !rckPub || !userPub || !delegated) return null;
    if (adminRootRaw !== void 0 && (!adminRoot || adminRoot.length !== 32)) return null;
    if (o.version !== 2) return null;
    return {
      version: 2,
      serverDomain: String(o.serverDomain),
      username: String(o.username),
      serverName: String(o.serverName),
      phoneDelegatedPubKey: phonePub,
      registrationUrl: String(o.registrationUrl),
      authCode: {
        version: 1,
        serial: String(authCode.serial),
        username: String(authCode.username ?? o.username),
        serverName: String(authCode.serverName ?? o.serverName),
        serverDomain: String(authCode.serverDomain ?? o.serverDomain),
        delegatedPubKey: delegated,
        userPubKey: userPub,
        issuedAt: Number(authCode.issuedAt),
        expiresAt: Number(authCode.expiresAt),
        ...(adminRoot ? {
          adminRootPubKey: adminRoot
        } : {})
      },
      authCodeUserSignature: authUserSig,
      installerGitRef: String(o.installerGitRef ?? ""),
      rckPubKey: rckPub,
      ...(o.bootUnlockMode === "approve" || o.bootUnlockMode === "auto" ? {
        bootUnlockMode: o.bootUnlockMode
      } : {}),
      ...(o.diskEncryption === "luks" || o.diskEncryption === "none" ? {
        diskEncryption: o.diskEncryption
      } : {})
    };
  }

  // src/recipeVerifyEngine.ts
  function verifyRecipeChain(recipeJson, now, account, pins) {
    const refused = JSON.stringify({
      ok: false,
      reason: "bad-encoding"
    });
    const parsed2 = JSON.parse(recipeJson);
    const envelope = parsed2.blob !== void 0;
    if (envelope && (!parsed2.blob || typeof parsed2.blob !== "object" || typeof parsed2.blobSignature !== "string")) return refused;
    const nested = envelope ? parsed2.blob : parsed2;
    if (nested.kind === "org") return refused;
    const blob = parseInstallBlob(nested);
    if (!blob) return refused;
    return JSON.stringify(verifyRecipeTrust({
      trust: parsed2.recipeTrust,
      authPin: parsed2.authPin,
      blob,
      now,
      ...(account ? {
        expected: {
          username: account
        }
      } : {}),
      ...(pins ? {
        pins
      } : {})
    }));
  }
  globalThis.FlagshipRecipeTrust = {
    verifyRecipeChain,
    version: 1
  };
})();
