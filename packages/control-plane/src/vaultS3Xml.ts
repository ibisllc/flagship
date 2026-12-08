interface XmlNode {name: string; children: XmlNode[]; text: string}
function decode(text: string): string {
  return text.replace(/&([^;]*);|&/g, (entity, name: string | undefined) => {
    const values: Record<string, string> = {amp: "&", lt: "<", gt: ">", quot: '"', apos: "'"};
    if (name && Object.hasOwn(values, name)) return values[name]!;
    if (name && /^(#x[0-9a-fA-F]+|#[0-9]+)$/.test(name)) {
      const n = name.startsWith("#x") ? parseInt(name.slice(2), 16) : Number(name.slice(1));
      if (Number.isInteger(n) && n > 0 && n <= 0x10ffff && !(n >= 0xd800 && n <= 0xdfff)) return String.fromCodePoint(n);
    }
    throw new Error("vault store: invalid XML entity");
  });
}
/** Small bounded S3 response reader: no DTDs, external entities, CDATA or mixed content. */
function parse(text: string, rootName: string): XmlNode {
  if (typeof text !== "string" || text.length > 2_097_152) throw new Error("vault store: XML too large");
  text = text.replace(/^\uFEFF/, "").trim().replace(/^<\?xml\s[^?]*\?>\s*/, "");
  const stack: XmlNode[] = [], roots: XmlNode[] = [];
  let position = 0, count = 0;
  for (const match of text.matchAll(/<[^<>]*>|[^<]+/g)) {
    if (match.index !== position) throw new Error("vault store: malformed XML");
    const token = match[0]; position += token.length;
    if (!token.startsWith("<")) {
      if (!stack.length) {if (token.trim()) throw new Error("vault store: extra XML text");}
      else stack[stack.length - 1]!.text += decode(token);
      continue;
    }
    const close = /^<\/([A-Za-z][A-Za-z0-9]*)>$/.exec(token);
    if (close) {
      if (stack.pop()?.name !== close[1]) throw new Error("vault store: mismatched XML");
      continue;
    }
    const open = /^<([A-Za-z][A-Za-z0-9]*)(?:\s+xmlns="[^"<>]*")?\s*(\/?)>$/.exec(token);
    if (!open || ++count > 20_000 || stack.length >= 16) throw new Error("vault store: unsupported XML");
    const node: XmlNode = {name: open[1]!, children: [], text: ""};
    if (stack.length) stack[stack.length - 1]!.children.push(node); else roots.push(node);
    if (!open[2]) stack.push(node);
  }
  if (position !== text.length || stack.length || roots.length !== 1 || roots[0]!.name !== rootName) throw new Error("vault store: invalid XML root");
  const root = roots[0]!;
  const valid = (node: XmlNode): boolean => (!node.children.length || !node.text.trim()) && node.children.every(valid);
  if (!valid(root)) throw new Error("vault store: mixed XML content");
  return root;
}
function value(node: XmlNode, name: string): string {
  const found = node.children.filter(c => c.name === name);
  if (found.length !== 1 || found[0]!.children.length) throw new Error("vault store: missing or repeated XML field");
  return found[0]!.text;
}
export function parseVaultUploadId(xml: string): string {
  return uploadId(value(parse(xml, "InitiateMultipartUploadResult"), "UploadId"));
}
function uploadId(text: string): string {
  if (!text.length || text.length > 2048 || /[\x00-\x20\x7f]/.test(text)) throw new Error("vault store: invalid upload ID");
  return text;
}
export function parseVaultMultipartPage(xml: string): {uploads: Array<{key: string; uploadId: string}>; next: {key: string; uploadId: string} | null} {
  const root = parse(xml, "ListMultipartUploadsResult");
  if (value(root, "EncodingType") !== "url") throw new Error("vault store: unexpected key encoding");
  const truncated = value(root, "IsTruncated");
  if (truncated !== "true" && truncated !== "false") throw new Error("vault store: invalid truncation flag");
  const uploads = root.children.filter(c => c.name === "Upload").map(node => ({key: decodeURIComponent(value(node, "Key")), uploadId: uploadId(value(node, "UploadId"))}));
  if (uploads.length > 1000) throw new Error("vault store: oversized upload page");
  const next = truncated === "true" ? {key: decodeURIComponent(value(root, "NextKeyMarker")), uploadId: uploadId(value(root, "NextUploadIdMarker"))} : null;
  if (next && (!next.key.length || next.key.length > 1024)) throw new Error("vault store: invalid key marker");
  return {uploads, next};
}
export async function readVaultS3Xml(response: Response): Promise<string> {
  if (!response.body) throw new Error("vault store: missing XML body");
  const reader = response.body.getReader(), decoder = new TextDecoder("utf-8", {fatal: true});
  let size = 0, text = "";
  try {
    for (;;) {
      const {done, value} = await reader.read();
      if (done) return text + decoder.decode();
      size += value.length;
      if (size > 2_097_152) throw new Error("vault store: XML too large");
      text += decoder.decode(value, {stream: true});
    }
  } finally {try {await reader.cancel();} finally {reader.releaseLock();}}
}
