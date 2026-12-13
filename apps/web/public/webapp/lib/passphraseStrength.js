// Is a passphrase easy to guess? Runs only on this device: the passphrase and
// the word list below never leave the browser, and nothing here makes a request.
//
// This is advice, never a gate. The owner decides what locks their own browser,
// so a weak passphrase is warned about once and then allowed ("Use it anyway").
// The minimum length in keystore.js is the only hard rule.

// The most-guessed passwords and words, lowercase. Matched after undoing
// common look-alike swaps (@→a, 0→o …) and trimming digits and symbols from
// the ends, so "P@ssw0rd123!" is caught as "password".
export const COMMON_WORDS = "password pass passwd passphrase letmein welcome login admin administrator root user guest master secret qwerty qwertyuiop qwertz azerty asdf asdfgh asdfghjkl zxcvbn zxcvbnm qazwsx 1qaz2wsx iloveyou loveyou monkey dragon football baseball basketball soccer hockey batman superman spiderman starwars pokemon sunshine princess shadow michael jordan ashley jessica daniel thomas charlie hunter killer tigger trustno1 abc abcd abcde abcdef abcdefg abcdefgh abc123 test testing tester demo sample changeme default flagship flagshipserver flagshipserver1 computer internet freedom whatever nothing everything summer winter spring autumn january february march april june july august september october november december google apple iphone android samsung facebook twitter youtube netflix amazon microsoft windows linux mustang ferrari porsche corvette harley liverpool arsenal chelsea barcelona madrid yankees lakers cowboys cheese chocolate coffee cookie banana pepper ginger butter hello hellohello helloworld goodbye thanks mypassword mypass newpassword password1 passw0rd p4ssw0rd pa55word pa55w0rd contraseña motdepasse passwort love lover family friend friends forever angel angels heaven freedom money lucky happy smile pretty naruto goku pikachu mario zelda minecraft fortnite roblox anime";
const COMMON = new Set(COMMON_WORDS.split(" "));

const LEET = { "@": "a", "4": "a", "8": "b", "3": "e", "6": "g", "1": "l", "!": "i", "0": "o", "$": "s", "5": "s", "7": "t", "+": "t" };

const KEYBOARD_ROWS = ["1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "qazwsxedcrfvtgbyhnujmikolp"];

function normalizeForDictionary(p) {
  const trimmed = p.toLowerCase().replace(/^[0-9!?.#*_\- ]+|[0-9!?.#*_\- ]+$/g, "");
  const unleeted = Array.from(trimmed, (c) => LEET[c] ?? c).join("");
  return [trimmed, unleeted, unleeted.replace(/[-_. ]/g, "")];
}

function isRepeatedUnit(p) {
  for (let u = 1; u <= Math.floor(p.length / 2); u++) {
    if (p.length % u === 0 && p.slice(0, u).repeat(p.length / u) === p) return true;
  }
  return false;
}

function sequentialShare(p) {
  if (p.length < 4) return 0;
  const pairs = p.length - 1;
  let steps = 0;
  for (let i = 0; i < pairs; i++) {
    const d = p.charCodeAt(i + 1) - p.charCodeAt(i);
    if (d === 1 || d === -1) steps++;
  }
  return steps / pairs;
}

function onKeyboardRow(p) {
  const lower = p.toLowerCase();
  if (lower.length < 4) return false;
  return KEYBOARD_ROWS.some((row) => {
    const rev = Array.from(row).reverse().join("");
    return row.includes(lower) || rev.includes(lower);
  });
}

function classCount(p) {
  return [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((re) => re.test(p)).length;
}

/**
 * @param {string} passphrase
 * @returns {{ weak: boolean, reasons: string[] }} reasons are codes, not user text:
 *   "repeated", "few-characters", "sequence", "keyboard", "common", "digits-only", "short-and-simple"
 */
export function assessPassphrase(passphrase) {
  const p = typeof passphrase === "string" ? passphrase : "";
  const reasons = [];
  if (p.length === 0) return { weak: false, reasons };

  if (isRepeatedUnit(p)) reasons.push("repeated");
  if (p.length < 16 && new Set(p).size <= 3 && !reasons.includes("repeated")) reasons.push("few-characters");
  if (sequentialShare(p) >= 0.7) reasons.push("sequence");
  if (onKeyboardRow(p)) reasons.push("keyboard");
  if (normalizeForDictionary(p).some((n) => COMMON.has(n) || (n.length > 0 && isRepeatedUnit(n) && COMMON.has(n.slice(0, n.length / 2))))) {
    reasons.push("common");
  }
  if (/^[0-9]+$/.test(p) && p.length < 14 && !reasons.length) reasons.push("digits-only");
  if (p.length < 10 && classCount(p) <= 1 && !reasons.length) reasons.push("short-and-simple");

  return { weak: reasons.length > 0, reasons };
}
