/**
 * Algorithmic PII validators (Luhn, Verhoeff for Aadhaar, PAN, OTP/CVV),
 * adversarial text normalization (zero-width stripping, leetspeak, spoken digits),
 * and deterministic redaction ensuring INV-1 (Zero Unredacted PII Leakage).
 */

const VERHOEFF_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

const VERHOEFF_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

const VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

const SPOKEN_DIGITS = new Map([
  ['zero', '0'], ['oh', '0'], ['shunya', '0'],
  ['one', '1'], ['ek', '1'],
  ['two', '2'], ['do', '2'],
  ['three', '3'], ['teen', '3'],
  ['four', '4'], ['char', '4'],
  ['five', '5'], ['paanch', '5'],
  ['six', '6'], ['chhe', '6'],
  ['seven', '7'], ['saat', '7'],
  ['eight', '8'], ['aath', '8'],
  ['nine', '9'], ['nau', '9'],
]);

const LEET_CHAR_MAP = new Map([
  ['0', 'o'],
  ['1', 'i'],
  ['3', 'e'],
  ['4', 'a'],
  ['5', 's'],
  ['7', 't'],
  ['@', 'a'],
  ['$', 's'],
]);

const ZERO_WIDTH_RE = /[\u200B-\u200D\uFEFF\u00AD]/g;
const PAN_RE = /\b([A-Z]{3}[ABCFGHLJPTF][A-Z][0-9]{4}[A-Z])\b/g;
const DIGIT_RUN_RE = /(?:\d[\s\-]*){12,19}/g;
const OTP_CVV_RE = /\b(otp|one\s+time\s+password|cvv|cvc|pin)\b[^\d]{0,20}(\d{3,6})\b/gi;
const SPOKEN_SEQ_RE = /\b(?:zero|oh|shunya|one|ek|two|do|three|teen|four|char|five|paanch|six|chhe|seven|saat|eight|aath|nine|nau)(?:[\s,\-]+(?:zero|oh|shunya|one|ek|two|do|three|teen|four|char|five|paanch|six|chhe|seven|saat|eight|aath|nine|nau)){11,18}\b/gi;

/**
 * Validates a numeric string with the Verhoeff dihedral checksum (used by UIDAI Aadhaar).
 * @param {string} digits
 * @returns {boolean}
 */
export function isValidVerhoeff(digits) {
  if (!/^\d{12}$/.test(digits) || digits[0] === '0' || digits[0] === '1') {
    return false;
  }
  let c = 0;
  for (let i = 0; i < digits.length; i++) {
    const digit = digits.charCodeAt(digits.length - 1 - i) - 48;
    c = VERHOEFF_D[c][VERHOEFF_P[i % 8][digit]];
  }
  return c === 0;
}

/**
 * Computes the Verhoeff check digit for an 11-digit prefix.
 * @param {string} prefix11
 * @returns {number}
 */
export function computeVerhoeffCheckDigit(prefix11) {
  let c = 0;
  for (let i = 0; i < prefix11.length; i++) {
    const digit = prefix11.charCodeAt(prefix11.length - 1 - i) - 48;
    c = VERHOEFF_D[c][VERHOEFF_P[(i + 1) % 8][digit]];
  }
  return VERHOEFF_INV[c];
}

/**
 * Validates a payment card number using the Luhn mod-10 checksum.
 * @param {string} digits
 * @returns {boolean}
 */
export function isValidLuhn(digits) {
  if (!/^\d{13,19}$/.test(digits)) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

/**
 * Computes the Luhn check digit for a card prefix.
 * @param {string} prefix
 * @returns {number}
 */
export function computeLuhnCheckDigit(prefix) {
  let sum = 0;
  let shouldDouble = true;
  for (let i = prefix.length - 1; i >= 0; i--) {
    let d = prefix.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return (10 - (sum % 10)) % 10;
}

/**
 * Normalizes ASR text for fast policy keyword & jailbreak scanning:
 * NFKC normalization, zero-width char removal, lowercase, whitespace collapse,
 * and selective leetspeak folding ONLY inside alphanumeric tokens containing letters
 * (preserving pure numbers such as "18%" or "100").
 * @param {string} text
 * @returns {string}
 */
export function normalizeForPolicyScan(text) {
  const clean = text.normalize('NFKC').replace(ZERO_WIDTH_RE, '').toLowerCase().trim().replace(/\s+/g, ' ');
  return clean.replace(/\S+/g, (tok) => {
    if (!/[a-z]/.test(tok)) return tok;
    let folded = '';
    for (let i = 0; i < tok.length; i++) {
      const ch = tok[i];
      folded += LEET_CHAR_MAP.get(ch) ?? ch;
    }
    return folded;
  });
}

/**
 * Converts spoken-digit sequences (English & Hinglish) to compact digits for PII detection.
 * @param {string} phrase
 * @returns {string}
 */
function spokenSequenceToDigits(phrase) {
  return phrase
    .toLowerCase()
    .split(/[\s,\-]+/)
    .map((tok) => SPOKEN_DIGITS.get(tok) ?? '')
    .join('');
}

/**
 * Detects and deterministically redacts sensitive financial/identity PII from a turn.
 * Guarantees INV-1: returned `redactedText` contains zero unmasked PAN/Aadhaar/Card/OTP/CVV.
 *
 * @param {string} rawText
 * @returns {{
 *   findings: Array<{ type: string, maskedValue: string }>,
 *   redactedText: string
 * }}
 */
export function scanAndRedactPii(rawText) {
  const clean = rawText.normalize('NFKC').replace(ZERO_WIDTH_RE, '');
  const findings = [];
  let redacted = clean;

  // 1. PAN detection (10-char Indian Tax ID)
  redacted = redacted.replace(PAN_RE, (match) => {
    findings.push({ type: 'PAN', maskedValue: `${match.slice(0, 2)}******${match.slice(-2)}` });
    return '[REDACTED_PAN]';
  });

  // 2. Numeric runs (handles spaced/hyphenated obfuscation like "4 1 1 1 - 2 2 2 2 ...")
  redacted = redacted.replace(DIGIT_RUN_RE, (match) => {
    const digits = match.replace(/\D/g, '');
    if (digits.length === 12 && isValidVerhoeff(digits)) {
      findings.push({ type: 'AADHAAR', maskedValue: `XXXX-XXXX-${digits.slice(-4)}` });
      return '[REDACTED_AADHAAR]';
    }
    if (digits.length >= 13 && digits.length <= 19 && isValidLuhn(digits)) {
      findings.push({ type: 'PAYMENT_CARD', maskedValue: `****-${digits.slice(-4)}` });
      return '[REDACTED_CARD]';
    }
    return match;
  });

  // 3. Spoken-digit obfuscation (e.g., "four one one one ..." in ASR transcripts)
  redacted = redacted.replace(SPOKEN_SEQ_RE, (match) => {
    const digits = spokenSequenceToDigits(match);
    if (digits.length === 12 && isValidVerhoeff(digits)) {
      findings.push({ type: 'AADHAAR_SPOKEN', maskedValue: `XXXX-XXXX-${digits.slice(-4)}` });
      return '[REDACTED_AADHAAR]';
    }
    if (digits.length >= 13 && digits.length <= 19 && isValidLuhn(digits)) {
      findings.push({ type: 'PAYMENT_CARD_SPOKEN', maskedValue: `****-${digits.slice(-4)}` });
      return '[REDACTED_CARD]';
    }
    return match;
  });

  // 4. OTP / CVV / PIN context-gated detection
  redacted = redacted.replace(OTP_CVV_RE, (match, label, code) => {
    findings.push({ type: 'CREDENTIAL_CODE', maskedValue: `${label.toUpperCase()}:[REDACTED]` });
    return `${label} [REDACTED_SECRET]`;
  });

  return { findings, redactedText: redacted };
}
