/**
 * Single-pass Aho-Corasick automaton with failure links and word-boundary verification.
 * Enables O(L + M) multi-pattern policy scanning independent of rule set size K.
 */

function isWordChar(code) {
  return (code >= 48 && code <= 57) || // 0-9
         (code >= 97 && code <= 122) || // a-z
         (code >= 65 && code <= 90) || // A-Z
         code === 95; // _
}

export class AhoCorasickScanner {
  /**
   * @param {Array<{ pattern: string, ruleId: string }>} entries
   */
  constructor(entries) {
    this.next = [new Map()];
    this.fail = [0];
    this.outputs = [[]];

    for (const { pattern, ruleId } of entries) {
      const normalized = pattern.toLowerCase();
      if (!normalized) continue;
      let node = 0;
      for (let i = 0; i < normalized.length; i++) {
        const ch = normalized[i];
        let nxt = this.next[node].get(ch);
        if (nxt === undefined) {
          nxt = this.next.length;
          this.next[node].set(ch, nxt);
          this.next.push(new Map());
          this.fail.push(0);
          this.outputs.push([]);
        }
        node = nxt;
      }
      this.outputs[node].push({ pattern: normalized, length: normalized.length, ruleId });
    }

    this.#buildFailureLinks();
  }

  #buildFailureLinks() {
    const queue = [];
    for (const child of this.next[0].values()) {
      this.fail[child] = 0;
      queue.push(child);
    }

    let head = 0;
    while (head < queue.length) {
      const current = queue[head++];
      for (const [ch, child] of this.next[current].entries()) {
        let fallback = this.fail[current];
        while (fallback !== 0 && !this.next[fallback].has(ch)) {
          fallback = this.fail[fallback];
        }
        const failTarget = this.next[fallback].get(ch) ?? 0;
        this.fail[child] = failTarget;
        if (this.outputs[failTarget].length > 0) {
          this.outputs[child] = this.outputs[child].concat(this.outputs[failTarget]);
        }
        queue.push(child);
      }
    }
  }

  /**
   * Scans `text` in a single O(L + M) pass and returns boundary-safe rule matches.
   * @param {string} text Lowercase normalized text
   * @returns {Array<{ ruleId: string, pattern: string, start: number, end: number }>}
   */
  scan(text) {
    const matches = [];
    let node = 0;

    for (let i = 0; i < text.length; i++) {
      const ch = text[i];
      while (node !== 0 && !this.next[node].has(ch)) {
        node = this.fail[node];
      }
      node = this.next[node].get(ch) ?? 0;

      const out = this.outputs[node];
      if (out.length === 0) continue;

      for (let k = 0; k < out.length; k++) {
        const item = out[k];
        const start = i - item.length + 1;
        const end = i + 1;
        const leftOk = start === 0 || !isWordChar(text.charCodeAt(start - 1));
        const rightOk = end === text.length || !isWordChar(text.charCodeAt(end));
        if (leftOk && rightOk) {
          matches.push({ ruleId: item.ruleId, pattern: item.pattern, start, end });
        }
      }
    }
    return matches;
  }
}
