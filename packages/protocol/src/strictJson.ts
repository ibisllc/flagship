/**
 * Duplicate-member-safe JSON parsing (docs/architecture-v2/pq-suites.md §26.8). `JSON.parse` keeps the last of two
 * equal member names, so a signed object could be read differently by two parsers; every §26-§35 structure that
 * arrives as text goes through `parseJsonStrict`, which refuses a duplicate member name (compared after unescaping,
 * so `"a"` and `"a"` collide) before the native parser collapses it.
 */

/** True when some object in `text` (valid JSON) names a member twice. */
export function hasDuplicateMember(text: string): boolean {
  const stack: (Set<string> | null)[] = [];
  let expectKey = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      const top = stack[stack.length - 1];
      if (expectKey && top) {
        const key = JSON.parse(text.slice(i, j + 1)) as string;
        if (top.has(key)) return true;
        top.add(key);
        expectKey = false;
      }
      i = j;
    } else if (ch === "{") {
      stack.push(new Set());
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

/** `JSON.parse` that also refuses duplicate member names; throws `SyntaxError` for either fault. */
export function parseJsonStrict(text: string): unknown {
  const v: unknown = JSON.parse(text);
  if (hasDuplicateMember(text)) throw new SyntaxError("duplicate JSON member");
  return v;
}
