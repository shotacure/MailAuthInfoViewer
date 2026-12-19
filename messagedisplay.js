// messagedisplay.js
// Mail Auth Info Viewer — メッセージ表示画面に認証情報ダッシュボードを構築
// Copyright (C) 2025 Shota (SHOWTIME)
// License: GPL-3.0

(async () => {
  try {
    // =========================================================
    // i18n ヘルパー: browser.i18n.getMessage のショートハンド
    // =========================================================
    const msg = (id) => browser.i18n.getMessage(id) || id;

    // =========================================================
    // HTML エスケープ: XSS防止のため、ユーザー由来文字列は必ず通す
    // =========================================================
    const escapeHTML = (str) => {
      if (!str) return "";
      return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
                .replace(/"/g, "&quot;").replace(/'/g, "&#039;");
    };

    // =========================================================
    // 日時パース: Received ヘッダのタイムスタンプを Date オブジェクトに変換
    // =========================================================
    const parseReceivedDate = (line) => {
      const dateMatch = line.match(/;\s*(.+)$/);
      if (dateMatch) {
        const d = new Date(dateMatch[1].trim());
        if (!isNaN(d.getTime())) return d;
      }
      return null;
    };

    // =========================================================
    // IP アドレス判定ヘルパー群
    // =========================================================
    const isIPv4Like = (s) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s);
    const isIPv6Like = (s) => /^[a-fA-F0-9:]+$/.test(s) && s.includes(':');

    // プライベートIPアドレス判定（内部/外部ネットワーク分類用）
    const isPrivateIP = (ip) => {
      if (!ip) return false;
      if (ip.includes(':')) {
        const lower = ip.toLowerCase();
        return lower === '::1' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd');
      }
      const parts = ip.split('.').map(Number);
      if (parts.length !== 4) return false;
      // 100.64.0.0/10 は RFC 6598 の共有アドレス空間（キャリアグレード NAT 等の内部用）で、
      // インターネットからは到達できない（例: xspmail の内部 LMTP ホップ "(100.120.25.83)"）。
      // 169.254.0.0/16 はリンクローカル
      return (parts[0] === 10) ||
             (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
             (parts[0] === 192 && parts[1] === 168) ||
             (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) ||
             (parts[0] === 169 && parts[1] === 254) ||
             (parts[0] === 127);
    };

    // Received ヘッダの from 句からIPアドレスを抽出
    // includeParenIPv6=false の場合は角括弧なしの括弧内 IPv6 を対象外とする
    // （authserv 信頼ホストの境界検出で、従来の判定結果を変えないため）
    const extractIPFromReceived = (line, includeParenIPv6 = true) => {
      if (!line) return null;
      // 角括弧内のIPv4/IPv6 (例: [192.168.1.1])
      const bracketMatch = line.match(/\[([^\]]+)\]/);
      if (bracketMatch && (isIPv4Like(bracketMatch[1]) || isIPv6Like(bracketMatch[1]))) {
        return bracketMatch[1];
      }
      // 括弧内のIPv4 (例: (192.168.1.1))
      const parenMatch = line.match(/\((\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\)/);
      if (parenMatch) return parenMatch[1];
      // 括弧内のIPv6 (例: (2603:10a6:10:360::8))
      // Exchange Online / Exchange Server は角括弧を付けずに括弧内へ IPv6 を記録する。
      // "(Postfix)" 等のコメントや時刻表記との誤マッチを避けるため、
      // コロンを2つ以上含む IPv6 形式の文字列のみを対象とする。
      const parenV6Match = includeParenIPv6 && line.match(/\(([a-fA-F0-9:]+)\)/);
      if (parenV6Match && isIPv6Like(parenV6Match[1]) && (parenV6Match[1].match(/:/g) || []).length >= 2) {
        return parenV6Match[1];
      }
      return null;
    };

    // =========================================================
    // 国際化ドメイン名（IDN）の表記変換とホモグラフ判定ヘルパー群
    // =========================================================
    // ホモグラフ攻撃は、見た目がそっくりな別の文字（キリル文字の "а" とラテン文字の "a" 等）や
    // 紛らわしい文字列（"rn" と "m"、"1" と "l" 等）で、実在のドメインになりすます手口。
    // 攻撃者は偽ドメインを自分で取得して SPF/DKIM/DMARC を正しく設定できるため、
    // 認証がすべて pass しても安全とは言えない。ここではドメインの文字そのものを検査する。
    //
    // 表記の扱い:
    //   - 比較は常に ASCII 表記（Punycode、"xn--" 形式）にそろえて行う。
    //     URL の hostname はブラウザが ASCII 表記に変換するが、ヘッダ From 等は
    //     Unicode のまま渡ることがあり、そのまま比べると同一ドメインでも不一致になる。
    //   - 利用者への表示には Unicode 表記を併記し、実際の文字を確認できるようにする。

    // Punycode（RFC 3492）のデコード。"xn--" を除いた部分を受け取り Unicode 文字列を返す。
    // ブラウザには ASCII→Unicode 方向の標準 API が無いため、仕様どおりに実装する。
    const punycodeDecode = (input) => {
      const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700;
      const adapt = (delta, numPoints, firstTime) => {
        let k = 0;
        delta = firstTime ? Math.floor(delta / damp) : (delta >> 1);
        delta += Math.floor(delta / numPoints);
        for (; delta > ((base - tMin) * tMax) >> 1; k += base) {
          delta = Math.floor(delta / (base - tMin));
        }
        return Math.floor(k + (base - tMin + 1) * delta / (delta + skew));
      };
      const digitOf = (cp) => {
        if (cp >= 0x30 && cp <= 0x39) return cp - 0x16; // 0-9 → 26-35
        if (cp >= 0x41 && cp <= 0x5A) return cp - 0x41; // A-Z → 0-25
        if (cp >= 0x61 && cp <= 0x7A) return cp - 0x61; // a-z → 0-25
        return base;
      };
      const output = [];
      // 最後の "-" より前は基本文字（ASCII）がそのまま並ぶ
      const basicEnd = Math.max(input.lastIndexOf("-"), 0);
      for (let j = 0; j < basicEnd; j++) {
        if (input.charCodeAt(j) >= 0x80) throw new Error("invalid punycode");
        output.push(input.charCodeAt(j));
      }
      let n = 128, i = 0, bias = 72;
      for (let idx = basicEnd > 0 ? basicEnd + 1 : 0; idx < input.length; ) {
        const oldi = i;
        for (let w = 1, k = base; ; k += base) {
          if (idx >= input.length) throw new Error("invalid punycode");
          const d = digitOf(input.charCodeAt(idx++));
          if (d >= base) throw new Error("invalid punycode");
          i += d * w;
          const t = k <= bias ? tMin : (k >= bias + tMax ? tMax : k - bias);
          if (d < t) break;
          w *= base - t;
        }
        const len = output.length + 1;
        bias = adapt(i - oldi, len, oldi === 0);
        n += Math.floor(i / len);
        i %= len;
        output.splice(i++, 0, n);
      }
      return String.fromCodePoint(...output);
    };

    // ドメインを ASCII 表記（Punycode）に正規化する。URL パーサの IDNA 処理に任せることで、
    // 大文字・全角英数字などの正規化も同時に行う。変換できない文字列は小文字化のみ。
    const domainToAscii = (domain) => {
      if (!domain) return "";
      try {
        return new URL(`http://${domain}/`).hostname.replace(/\.$/, "");
      } catch {
        return domain.toLowerCase();
      }
    };

    // ドメインを Unicode 表記に変換する（表示・文字種判定用）。デコードできないラベルはそのまま。
    const domainToUnicode = (domain) => {
      return domainToAscii(domain).split(".").map(label => {
        if (!label.startsWith("xn--")) return label;
        try { return punycodeDecode(label.slice(4)); } catch { return label; }
      }).join(".");
    };

    // ラテン文字と見分けにくい文字 → 見た目が同じラテン文字（またはそれに近い ASCII 表記）。
    // Unicode の confusables（UTS #39）のうち、ドメイン（小文字化済み）で
    // ラテン文字の偽装に使われるものに絞っている。"0"→"o" と "1"→"l" は ASCII 同士の紛らわしさ。
    const CONFUSABLE_TO_LATIN = {
      // キリル文字
      "а": "a", "с": "c", "ԁ": "d", "е": "e", "һ": "h", "і": "i", "ј": "j", "к": "k",
      "ӏ": "l", "о": "o", "р": "p", "ԛ": "q", "ѕ": "s", "ѵ": "v", "ԝ": "w", "х": "x",
      "у": "y", "ү": "y",
      // ギリシャ文字
      "α": "a", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "υ": "u", "χ": "x",
      // アルメニア文字
      "ա": "w", "հ": "h", "ո": "n", "ս": "u", "ց": "g", "զ": "q", "օ": "o",
      // ラテン文字の拡張（ASCII の字と見分けにくいもの）
      "ı": "i", "ɑ": "a", "ɡ": "g", "ɩ": "i", "ǀ": "l", "ȷ": "j",
      // ASCII 同士
      "0": "o", "1": "l"
    };
    // ラテン文字の拡張のうち、ASCII の字になりすますために使われるもの（文字種の混在が無くても警告）
    const LATIN_LOOKALIKES = new Set(["ı", "ɑ", "ɡ", "ɩ", "ǀ", "ȷ"]);

    // 文字種の判定。数字・ハイフン等の共通文字（Common / Inherited）は判定対象外として null を返す。
    const SCRIPT_TESTS = [
      "Latin", "Cyrillic", "Greek", "Armenian", "Georgian", "Hebrew", "Arabic", "Cherokee",
      "Han", "Hiragana", "Katakana", "Hangul", "Bopomofo", "Thai", "Devanagari", "Ethiopic"
    ].map(name => [name, new RegExp(`\\p{Script=${name}}`, "u")]);
    const scriptOf = (ch) => {
      if (/[\p{Script=Common}\p{Script=Inherited}]/u.test(ch)) return null;
      for (const [name, re] of SCRIPT_TESTS) {
        if (re.test(ch)) return name;
      }
      return "Other";
    };
    // 1つのラベル内で混在しても正当とみなす文字種の組み合わせ（UTS #39 "Highly Restrictive"）。
    // 日本語・中国語・韓国語の表記ではラテン文字・漢字・かな等の併用が日常的なため。
    const ALLOWED_SCRIPT_MIXES = [
      ["Latin", "Han", "Hiragana", "Katakana"],
      ["Latin", "Han", "Bopomofo"],
      ["Latin", "Han", "Hangul"]
    ];

    // ドメインの「骨格」: 紛らわしい文字を代表の字にそろえた比較用の文字列。
    // 骨格が同じで実際のドメインが異なれば、利用者には同じドメインに見える可能性が高い。
    // 例: "pаypal.com"（キリル文字の а）、"paypa1.com"、"rnicrosoft.com" はいずれも
    //     "paypal.com" / "microsoft.com" と同じ骨格になる。
    // 合成文字は分解してアクセント記号を除き（"é"→"e"）、"rn"→"m"、"vv"→"w" もそろえる。
    const domainSkeleton = (domain) => {
      const base = domainToUnicode(domain).toLowerCase().normalize("NFKD").replace(/\p{M}/gu, "");
      return [...base].map(ch => CONFUSABLE_TO_LATIN[ch] || ch).join("")
        .replace(/rn/g, "m").replace(/vv/g, "w");
    };

    // ドメインの文字を検査し、ホモグラフ（見た目の偽装）の兆候を返す。
    //   mixed:   1つのラベル内で、正当な組み合わせ以外の文字種が混在している（例: ラテン＋キリル）
    //   whole:   ラベル全体がラテン文字以外の1文字種で、しかもラテン文字に見える字だけで
    //            できている（例: キリル文字だけの "аре"）。トップレベルドメインが同じ文字種
    //            （キリル文字のラベル＋".рф" 等）の場合は、その言語の正当な表記とみなす。
    //   latin:   ASCII の字になりすますためのラテン文字拡張（"ı" 等）を含む
    // 戻り値: { ascii, unicode, isIdn, reasons: [...], isDeceptive, chars: [{ch, script, code}] }
    const analyzeDomainHomograph = (domain) => {
      const ascii = domainToAscii(domain);
      const unicode = domainToUnicode(domain);
      const labels = unicode.split(".").filter(Boolean);
      const tld = labels[labels.length - 1] || "";
      const reasons = new Set();
      const chars = new Map();
      for (const label of labels) {
        const scripts = new Set();
        for (const ch of label) {
          const s = scriptOf(ch);
          if (s) scripts.add(s);
          // 利用者に提示するため、ASCII 以外の紛らわしい文字を記録する
          if (ch.codePointAt(0) > 0x7F && CONFUSABLE_TO_LATIN[ch] && !chars.has(ch)) {
            chars.set(ch, { ch, script: s || "", code: "U+" + ch.codePointAt(0).toString(16).toUpperCase().padStart(4, "0") });
          }
          if (LATIN_LOOKALIKES.has(ch)) reasons.add("latin");
        }
        const scriptList = Array.from(scripts);
        if (scriptList.length > 1 && !ALLOWED_SCRIPT_MIXES.some(mix => scriptList.every(s => mix.includes(s)))) {
          reasons.add("mixed");
        }
        if (scriptList.length === 1 && scriptList[0] !== "Latin") {
          const script = scriptList[0];
          const allLookalike = [...label].every(ch => !scriptOf(ch) || CONFUSABLE_TO_LATIN[ch]);
          const tldSameScript = [...tld].some(ch => scriptOf(ch) === script);
          if (allLookalike && !tldSameScript) reasons.add("whole");
        }
      }
      return {
        ascii,
        unicode,
        isIdn: ascii !== unicode,
        reasons: Array.from(reasons),
        isDeceptive: reasons.size > 0,
        chars: Array.from(chars.values())
      };
    };

    // 参照ドメイン群（組織ドメイン、ASCII 表記）の骨格索引を作る。
    // 戻り値の Map は 骨格 → 参照ドメイン。
    const buildSkeletonIndex = (domains) => {
      const index = new Map();
      for (const d of domains) {
        if (!d) continue;
        const sk = domainSkeleton(d);
        if (!index.has(sk)) index.set(sk, d);
      }
      return index;
    };
    // orgDomain（ASCII 表記の組織ドメイン）が、参照ドメインのどれかに「似せた別ドメイン」なら
    // その参照ドメインを返す。同一ドメインは対象外。該当しなければ null。
    const findLookalikeTarget = (orgDomain, skeletonIndex) => {
      if (!orgDomain || !skeletonIndex) return null;
      const target = skeletonIndex.get(domainSkeleton(orgDomain));
      return (target && target !== orgDomain) ? target : null;
    };

    // =========================================================
    // 双方向テキストの上書き（RLO / LRO）による文字列偽装の検知
    // =========================================================
    // U+202E (RLO) / U+202D (LRO) は、文字本来の書字方向を無視して並び順を強制的に反転させる制御文字。
    // 攻撃者は「ＥＴＣ」を「ＣＴＥ」の順で格納して RLO で包み、画面上は正しく読ませつつ
    // 迷惑メールフィルタのキーワード照合をすり抜ける。添付ファイル名では "invoice[U+202E]fdp.exe" のように
    // 拡張子を偽装する古典的な手口にも使われる。
    // アラビア語・ヘブライ語などの右から左に書く言語は、文字自体の性質（Unicode 双方向アルゴリズム）で
    // 正しく表示されるため上書きを必要としない。混在文の調整に使われるマーク（LRM/RLM/ALM）・
    // 埋め込み（LRE/RLE）・分離（LRI/RLI/FSI/PDI）は正当な用途があるため対象外とする。
    // さらに、上書きが実際に見た目の並びを変える場合だけを偽装とみなす:
    //   RLO の範囲に左から右の文字（ラテン文字・漢字・かな等）か数字が 2 字以上ある
    //   LRO の範囲に右から左の文字が 2 字以上ある
    // （右から左の文字を RLO で包んでも表示は変わらないため、そうした無害な使い方は検知しない）
    const BIDI_LRE = 0x202A, BIDI_RLE = 0x202B, BIDI_PDF = 0x202C, BIDI_LRO = 0x202D, BIDI_RLO = 0x202E;
    const BIDI_ISOLATE_START = new Set([0x2066, 0x2067, 0x2068]); // LRI / RLI / FSI
    const BIDI_PDI = 0x2069;
    // 右から左に書く文字（ヘブライ・アラビア・シリア・ターナ・ンコ等の文字ブロックと表示形）
    const RTL_CHAR_RE = /[\u0590-\u05FF\u0700-\u08FF\uFB1D-\uFB4F\u{10800}-\u{10FFF}\u{1E800}-\u{1EFFF}]|[\u0600-\u065F\u066A-\u06EF\u06FA-\u06FF\uFB50-\uFDFF\uFE70-\uFEFF]/u;
    // 数字（アラビア・インド数字を含む）。RLO の下では桁の並びが反転し、金額や番号の偽装になる
    const DIGIT_RE = /\p{Nd}/u;
    const LETTER_RE = /\p{L}/u;
    const PARAGRAPH_SEPARATOR_RE = /[\n\r\u001C-\u001E\u0085\u2029]/;

    // 文字列中に「見た目の並びを変える上書き」があれば true を返す。
    // 埋め込み・上書き・分離の入れ子をスタックで追い、各文字に効いている指定が上書きかどうかを判定する
    // （分離や埋め込みの内側では外側の上書きは効かない）。段落の区切りで指定は解除される。
    const hasReorderingBidiOverride = (text) => {
      if (!text || !/[\u202D\u202E]/.test(text)) return false;
      const stack = []; // { kind: "override" | "embed" | "isolate", dir: "rtl" | "ltr" }
      const counts = new Map(); // 上書き範囲（スタック要素）→ 逆向きの文字数
      for (const ch of text) {
        const cp = ch.codePointAt(0);
        if (PARAGRAPH_SEPARATOR_RE.test(ch)) { stack.length = 0; continue; }
        if (cp === BIDI_LRE || cp === BIDI_RLE) { stack.push({ kind: "embed" }); continue; }
        if (cp === BIDI_LRO || cp === BIDI_RLO) { stack.push({ kind: "override", dir: cp === BIDI_RLO ? "rtl" : "ltr" }); continue; }
        if (cp === BIDI_PDF) {
          if (stack.length > 0 && stack[stack.length - 1].kind !== "isolate") stack.pop();
          continue;
        }
        if (BIDI_ISOLATE_START.has(cp)) { stack.push({ kind: "isolate" }); continue; }
        if (cp === BIDI_PDI) {
          const idx = stack.map(e => e.kind).lastIndexOf("isolate");
          if (idx >= 0) stack.length = idx;
          continue;
        }
        const top = stack[stack.length - 1];
        if (!top || top.kind !== "override") continue;
        const isRtl = RTL_CHAR_RE.test(ch);
        const opposite = top.dir === "rtl"
          ? (DIGIT_RE.test(ch) || (LETTER_RE.test(ch) && !isRtl))
          : (isRtl && !DIGIT_RE.test(ch));
        if (opposite) {
          const n = (counts.get(top) || 0) + 1;
          if (n >= 2) return true;
          counts.set(top, n);
        }
      }
      return false;
    };

    // 双方向制御文字を目に見える記号に置き換える（偽装された表示名をパネル上で再現しないため）
    const BIDI_CONTROL_NAMES = {
      0x202A: "LRE", 0x202B: "RLE", 0x202C: "PDF", 0x202D: "LRO", 0x202E: "RLO",
      0x2066: "LRI", 0x2067: "RLI", 0x2068: "FSI", 0x2069: "PDI"
    };
    const revealBidiControls = (text) =>
      (text || "").replace(/[\u202A-\u202E\u2066-\u2069]/g, (ch) => `⟨${BIDI_CONTROL_NAMES[ch.codePointAt(0)]}⟩`);

    // ■ 生ヘッダ値のデコード（双方向制御文字の検査用）
    // Thunderbird がデコードして渡す件名・差出人名・添付ファイル名は、双方向制御文字が空白に置き換えられている
    // （Thunderbird 自身の表示では偽装が無効になる）。偽装を試みたこと自体は悪意の強い兆候なので、
    // 生ヘッダ（getRaw）の値を自前でデコードして検査する。デコード結果は検査と、偽装箇所の提示にだけ使う。
    const bytesToText = (bytes, charset) => {
      try { return new TextDecoder(charset || "utf-8").decode(bytes); } catch { return null; }
    };
    // 生のメッセージはバイト列をそのまま 1 文字ずつにした形（各文字 0〜255）で届くことがあるため、
    // その場合は UTF-8 として読み直す（8 ビットのまま書かれた UTF-8 のヘッダに対応する）
    const binaryToUtf8 = (s) => {
      if (!/[\x80-\xff]/.test(s) || /[^\x00-\xff]/.test(s)) return s;
      try {
        return new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(s, c => c.charCodeAt(0)));
      } catch { return s; }
    };
    // RFC 2047 の encoded-word（=?charset?B?...?= / =?charset?Q?...?=）をデコードする。
    // 隣り合う encoded-word の間の空白は区切りではないため取り除く（RFC 2047 6.2）。
    const decodeMimeWords = (value) => {
      const s = binaryToUtf8(value || "").replace(/(\?=)\s+(?==\?)/g, "$1");
      return s.replace(/=\?([^?]+)\?([BbQq])\?([^?]*)\?=/g, (whole, charset, enc, text) => {
        try {
          const bin = /b/i.test(enc)
            ? atob(text.replace(/\s+/g, ""))
            : text.replace(/_/g, " ").replace(/=([0-9A-Fa-f]{2})/g, (m, h) => String.fromCharCode(parseInt(h, 16)));
          // charset の後ろの言語指定（RFC 2231 の "*ja"）は除く
          const out = bytesToText(Uint8Array.from(bin, c => c.charCodeAt(0)), charset.replace(/\*.*$/, ""));
          return out === null ? whole : out;
        } catch { return whole; }
      });
    };
    // Content-Type / Content-Disposition の行から name / filename パラメータの値を取り出してデコードする。
    // RFC 2231（name*=charset'lang'%XX、name*0*= のような分割）と、引用符内の RFC 2047 の両方に対応する。
    const extractMimeFileNames = (headerLine) => {
      const unfolded = (headerLine || "").replace(/\r?\n[ \t]+/g, " ");
      const params = new Map(); // パラメータ名 → [{ index, value, extended }]
      const re = /;\s*((?:file)?name)(\*(\d+))?(\*)?\s*=\s*("(?:[^"\\]|\\.)*"|[^;\s]*)/gi;
      for (const m of unfolded.matchAll(re)) {
        const base = m[1].toLowerCase();
        let value = m[5];
        if (value.startsWith('"')) value = value.slice(1, -1).replace(/\\(.)/g, "$1");
        if (!params.has(base)) params.set(base, []);
        params.get(base).push({ index: m[3] === undefined ? 0 : Number(m[3]), value, extended: !!m[4] });
      }
      const names = [];
      for (const segments of params.values()) {
        segments.sort((a, b) => a.index - b.index);
        if (!segments.some(seg => seg.extended)) {
          names.push(decodeMimeWords(segments.map(seg => seg.value).join("")));
          continue;
        }
        // 拡張形式: 先頭の "charset'lang'" で文字コードを決め、%XX をバイト列に戻してまとめてデコードする
        let charset = "utf-8";
        let bin = "";
        segments.forEach((seg, i) => {
          let v = seg.value;
          if (seg.extended) {
            if (i === 0) {
              const head = v.match(/^([^']*)'[^']*'(.*)$/);
              if (head) { charset = head[1] || charset; v = head[2]; }
            }
            v = v.replace(/%([0-9A-Fa-f]{2})/g, (m, h) => String.fromCharCode(parseInt(h, 16)));
          }
          bin += v;
        });
        const out = bytesToText(Uint8Array.from(bin, c => c.charCodeAt(0) & 0xff), charset);
        if (out !== null) names.push(out);
      }
      return names;
    };

    // 表示名・件名・本文・添付ファイル名のうち、並びを変える上書きを含む箇所を返す。
    // 戻り値: ["displayName" | "subject" | "body" | "attachment", ...]（該当なしは空配列）
    const detectBidiOverrideSpoofing = (displayName, subject, bodyContent, attachmentNames) => {
      const locations = [];
      if (hasReorderingBidiOverride(displayName)) locations.push("displayName");
      if (hasReorderingBidiOverride(subject)) locations.push("subject");
      // 本文は文字参照（&#8238; 等）で書かれることもあるため、HTML を解釈した後のテキストで検査する。
      // 制御文字を含まない本文は解析を省く。
      if (bodyContent && /[\u202D\u202E]|&#(?:x202[de]|823[78]);/i.test(bodyContent)) {
        const isHtml = /<[a-z][\s\S]*>/i.test(bodyContent);
        const bodyText = isHtml
          ? (new DOMParser().parseFromString(bodyContent, "text/html").body?.textContent || "")
          : bodyContent;
        if (hasReorderingBidiOverride(bodyText)) locations.push("body");
      }
      if ((attachmentNames || []).some(hasReorderingBidiOverride)) locations.push("attachment");
      return locations;
    };

    // =========================================================
    // 既知の電子メール匿名化・転送（リレー）サービスのドメイン
    // =========================================================
    // これらのサービスはユーザーの実アドレスを隠蔽するため、
    // 元送信者の身元を「表示名」に保持しつつ、別ドメインの匿名アドレスから配信する。
    // 例: From: "original@sender.com [via Relay]" <random@mozmail.com>
    // 表示名と実アドレスのドメインが意図的に異なるため、なりすまし検知の対象外とする。
    const EMAIL_RELAY_DOMAINS = new Set([
      "mozmail.com",              // Firefox Relay
      "relay.firefox.com",        // Firefox Relay (legacy)
      "duck.com",                 // DuckDuckGo Email Protection
      "privaterelay.appleid.com", // Apple Hide My Email
      "simplelogin.com",          // SimpleLogin
      "simplelogin.fr",
      "simplelogin.co",
      "slmail.me",
      "aleeas.com",
      "anonaddy.com",             // AnonAddy / addy.io
      "anonaddy.me",
      "addy.io",
      "forwardemail.net",         // Forward Email
      "33mail.com",               // 33Mail
      "spamgourmet.com",          // SpamGourmet
    ]);

    // =========================================================
    // 転送サービスが「元メールの認証結果」を記録する独自ヘッダ
    // =========================================================
    // エイリアス転送サービスは元メールを受信した時点で SPF/DKIM/DMARC を検証し、
    // その結果を独自ヘッダに記録したうえで、自身のドメインで再署名して転送する。
    // 外側の認証（転送サービス→受信者）が pass しても元送信者の正当性は保証されないため、
    // このヘッダがある場合は「元送信者の DMARC pass」をグリーンの追加条件として用いる。
    // ヘッダ自体は暗号学的に検証できない報告値であり、判定を緩める方向には使わない。
    const RELAY_ORIGINAL_AUTH_HEADERS = [
      "x-anonaddy-authentication-results", // addy.io (AnonAddy)
    ];

    // =========================================================
    // 汎用の authserv-id 照合が成立しない受信プロバイダの定義
    // =========================================================
    // 以下のプロバイダは、受信境界の後ろにグローバル IP で接続された内部ホップが多段に続き
    // （最終配送ホストは認証を実施したホストではない）、しかも付与する A-R の authserv-id が
    // ホスト名と対応しないため、境界ホスト名との照合では正規の A-R を特定できない。
    //   - Microsoft 365 / Exchange Online:
    //       受信境界は EOP（*.mail.protection.outlook.com）。内部ホップは *.prod.outlook.com /
    //       *.outlook.office365.com。A-R に authserv-id 自体が無い（RFC 8601 非準拠）。
    //         Authentication-Results: spf=pass (sender IP is ...) smtp.mailfrom=...; dkim=pass ...
    //       現在の EOP は、ホスト名ではない固定の authserv-id "mx.microsoft.com" に版番号を添えて書く
    //       （ARC-Authentication-Results でも同じ名前を使う）。両方の書式を受け付ける。
    //         Authentication-Results: mx.microsoft.com 1; spf=pass (sender IP is ...) smtp.mailfrom=...; ...
    //   - mailbox.org:
    //       受信境界は mx*.mailbox.org。内部ホップは *.heinlein-hosting.de。
    //       authserv-id はホスト名ではない固定値 "incoming_mbo"。
    //   - Hostpoint:
    //       受信境界は mxin<番号>.mail.hostpoint.ch（Exim）。受信後は SpamAssassin による
    //       スキャンのため同一ホストへ自身で再投入し（from mailnull ... with local_*）、
    //       *.adm.hostpoint.ch / *.mail.hostpoint.internal の内部ホップへ LMTP で渡す。
    //       authserv-id は受信ホスト名ではないクラスタ名 "mxin-hosts.mail.hostpoint.ch"。
    //   - GMX（gmx.net / gmx.de / gmx.at / gmx.ch 共通の受信 MX）:
    //       受信境界の Received は by に固定名 mx-ha.gmx.net を記録し、個々のノードはコメント
    //       （例: "(mxgmx108 [212.227.15.151])"）に書く。内部ホップは続かないが、authserv-id は
    //       受信ホスト名ではなくドメイン名 "gmx.net" のため、境界ホスト名との照合では一致しない。
    //       gmx.com 等の国際版ドメインは別の MX を使い、同じ書式かは確認できていないため対象外。
    // これらは parseAuthResults の detectProviderRoute で境界を特定し、生ヘッダ順序で
    // A-R の付与位置を検証したうえで採用する。各定義:
    //   orgDomains:         プロバイダ自身のホストの組織ドメイン
    //   ingress:            外部から受け取る受信境界ホスト（by）のパターン
    //   providerAuthServId: プロバイダが付与する A-R の authserv-id（null は authserv-id 無し）。
    //                       書式が複数ある場合は配列で列挙する。authserv-id の後の版番号
    //                       （RFC 8601 の authres-version。例: "mx.microsoft.com 1" の "1"）は照合に含めない
    //   arPlacement:        プロバイダが A-R を付与する位置
    //                         "above": 受信境界の Received より上（EOP は受信後のヘッダとして積む）
    //                         "below": 受信境界の Received の直下（Postfix + milter 構成では、
    //                                  MTA 自身の Received の直後に milter のヘッダが挿入される）
    //   queueIdHeader:      "below" の位置は元メール先頭に置かれた偽 A-R と区別できないため、
    //                       受信時にプロバイダが付与するキュー ID ヘッダの値が受信境界の
    //                       Received の "id" と一致することを要求する（受信時に初めて決まる値で
    //                       送信者は予測できないため、プロバイダが実際に処理したことの証跡になる）
    //   localReinjection:   MTA が受信済みメールを同一ホストへ自身で再投入するホップ
    //                       （from <ローカルユーザー名> by <ホスト> with local*、IP なし）を、
    //                       同一サーバ内の処理として通過させるか
    //   detectInternal:     組織内で完結した配送を判定・注記する対象か
    const PROVIDER_INGRESS_RULES = [
      {
        name: "Microsoft 365",
        orgDomains: ["outlook.com", "office365.com"],
        ingress: /\.mail\.protection\.outlook\.com$/,
        // 旧来の authserv-id 無しの書式と、現在の "mx.microsoft.com <版番号>" の書式
        providerAuthServId: [null, "mx.microsoft.com"],
        arPlacement: "above",
        queueIdHeader: null,
        localReinjection: false,
        detectInternal: true
      },
      {
        name: "mailbox.org",
        orgDomains: ["mailbox.org", "heinlein-hosting.de"],
        ingress: /^mx\d*\.mailbox\.org$/,
        providerAuthServId: "incoming_mbo",
        arPlacement: "below",
        queueIdHeader: "x-rspamd-queue-id",
        localReinjection: false,
        detectInternal: false
      },
      {
        name: "Hostpoint",
        orgDomains: ["hostpoint.ch", "hostpoint.internal"],
        ingress: /^mxin\d+\.mail\.hostpoint\.ch$/,
        providerAuthServId: "mxin-hosts.mail.hostpoint.ch",
        // A-R はスパムスキャン後の再投入ホップと受信境界の Received の間に積まれる
        arPlacement: "above",
        queueIdHeader: null,
        localReinjection: true,
        detectInternal: false
      },
      {
        name: "GMX",
        orgDomains: ["gmx.net"],
        // mx-ha.gmx.net は DNS 上のホストではなく GMX が Received に書く固定名のため、完全一致で照合する
        ingress: /^mx-ha\.gmx\.net$/,
        providerAuthServId: "gmx.net",
        // A-R は受信境界の Received の直上に積まれる
        arPlacement: "above",
        queueIdHeader: null,
        localReinjection: false,
        detectInternal: false
      }
    ];

    // 受信ホスト名から該当するプロバイダ定義を返す（該当なしは undefined）
    const findProviderRule = (host) => {
      if (!host) return undefined;
      const getOrgDomain = window.getOrganizationalDomain || ((d) => d);
      const org = getOrgDomain(host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, ""));
      return PROVIDER_INGRESS_RULES.find(r => r.orgDomains.includes(org));
    };

    // =========================================================
    // 1. parseEnvelope - エンベロープ情報・アドレスアライメント・メーリングリスト検知
    // =========================================================
    // trustedDomains: 利用者の信頼済みドメイン（送信者ドメインが、これらに似せた別ドメインかの判定に使う）
    const parseEnvelope = (fullMsg, headers, msgHeader, trustedDomains) => {
      // ■ エンベロープ情報の抽出
      // envelope.from、return-path、またはauthorを評価し、送信元アドレスを特定
      const envelopeFromRaw =
        fullMsg.envelope?.from ||
        headers["return-path"]?.[0]?.replace(/^<|>$/g, "") ||
        fullMsg.author ||
        "Unknown";
      const envelopeFrom = envelopeFromRaw.replace(/^<|>$/g, "").trim();

      // delivered-to、envelope.to、またはrecipientsを評価し、宛先アドレスを特定
      const envelopeToRaw =
        (headers["delivered-to"] || []).join(", ") ||
        fullMsg.envelope?.to?.join(", ") ||
        (fullMsg.recipients || []).join(", ") ||
        "Unknown";
      const envelopeTo = envelopeToRaw.replace(/^<|>$/g, "").trim();

      // ■ ヘッダFrom（表示名とアドレス）の抽出
      // ※ rawヘッダのままだと文字化け(MIMEエンコードや生UTF-8)が発生するため、
      //   Thunderbirdがデコード済みの author 情報を優先する
      const headerFromRaw = msgHeader.author || headers["from"]?.[0] || "Unknown";
      let headerFromName = "";
      let headerFromAddress = "";

      // "Display Name <user@domain.com>" の形式をパース（末尾の <...> を採用）
      // 複数の角括弧がある場合は最後のものが正規アドレスと判断する
      const matches = Array.from(headerFromRaw.matchAll(/<([^>]+)>/g));
      if (matches.length > 0) {
        const lastMatch = matches[matches.length - 1];
        headerFromAddress = lastMatch[1].trim();
        headerFromName = headerFromRaw.substring(0, lastMatch.index).trim().replace(/"/g, '').trim();
      } else {
        headerFromAddress = headerFromRaw.replace(/^<|>$/g, "").trim();
      }

      // 比較用にドメイン部分を抽出し、ASCII 表記（Punycode）に正規化する
      // （Thunderbird の author は国際化ドメインを Unicode のまま返すことがあり、
      //   Authentication-Results やリンク先の ASCII 表記と比べると同一ドメインでも不一致になるため）
      const headerFromDomain = headerFromAddress.includes('@')
        ? domainToAscii(headerFromAddress.split('@')[1])
        : headerFromAddress.toLowerCase();
      const envelopeFromDomain = envelopeFrom.includes('@')
        ? domainToAscii(envelopeFrom.split('@')[1])
        : envelopeFrom.toLowerCase();

      // ■ 組織ドメイン (Organizational Domain) での比較 — RFC 7489 準拠
      // psl_data.js で定義された getOrganizationalDomain() を使用し、
      // Public Suffix List に基づいて正確な組織ドメインを抽出して比較する。
      // これにより aaa.bbb.google.com と ccc.google.com は共に google.com として一致する。
      const headerOrgDomain = window.getOrganizationalDomain
        ? window.getOrganizationalDomain(headerFromDomain)
        : headerFromDomain;
      const envelopeOrgDomain = window.getOrganizationalDomain
        ? window.getOrganizationalDomain(envelopeFromDomain)
        : envelopeFromDomain;

      const isDomainAligned = (headerOrgDomain === envelopeOrgDomain);

      // ■ メーリングリスト検知
      // List-Id または List-Unsubscribe ヘッダの存在でメーリングリスト経由と判断
      const isMailingList = !!(
        (headers["list-id"] && headers["list-id"].length > 0) ||
        (headers["list-unsubscribe"] && headers["list-unsubscribe"].length > 0)
      );

      // ■ メール匿名化/転送サービス経由かを判定
      // Firefox Relay 等のリレーサービスは、元送信者の身元を表示名に残しつつ、
      // 配信は別ドメインの匿名アドレスから行う。表示名と実アドレスの
      // ドメイン不一致が「正規の挙動」となるため、なりすまし検知を抑制する必要がある。
      const isEmailRelay = EMAIL_RELAY_DOMAINS.has(headerOrgDomain);

      // ■ 表示名なりすまし検知
      // 攻撃者が表示名にメールアドレスを埋め込み、受信者を欺く手口を検知する。
      // 例: From: "support@amazon.co.jp" <evil@attacker.com>
      // 表示名内のアドレスのドメインと実際のHeader Fromドメインを組織ドメインレベルで比較し、
      // 不一致の場合はなりすましの疑いとして警告フラグを立てる。
      // 実アドレスが既知のメールリレーサービスのドメインの場合は、転送パターンとして警告対象外。
      let isDisplayNameSpoofed = false;
      if (headerFromName && !isEmailRelay) {
        // 表示名から @ を含む文字列（メールアドレス候補）を抽出
        const emailInName = headerFromName.match(/[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}/);
        if (emailInName) {
          const spoofedDomain = domainToAscii(emailInName[0].split('@')[1]);
          const getOrgDomain = window.getOrganizationalDomain || ((d) => d);
          const spoofedOrgDomain = getOrgDomain(spoofedDomain);
          // 表示名内のドメインと実際のHeader Fromドメインが組織ドメインレベルで異なれば警告
          isDisplayNameSpoofed = (spoofedOrgDomain !== headerOrgDomain);
        }
      }

      // ■ Reply-To ドメイン不一致検知
      // Reply-To が Header From と異なる組織ドメインの場合、
      // フィッシングで返信先を攻撃者に誘導する手口の可能性がある
      // ※ メールリレーサービス経由の場合、Reply-To に元送信者を設定するのが通常のため除外
      let isReplyToMismatch = false;
      let replyToAddress = "";
      const replyToRaw = headers["reply-to"]?.[0] || "";
      if (replyToRaw && !isEmailRelay) {
        const replyToMatch = replyToRaw.match(/<([^>]+)>/);
        replyToAddress = replyToMatch ? replyToMatch[1].trim() : replyToRaw.replace(/^<|>$/g, "").trim();
        if (replyToAddress.includes('@')) {
          const replyToDomain = domainToAscii(replyToAddress.split('@')[1]);
          const getOrgDomain = window.getOrganizationalDomain || ((d) => d);
          const replyToOrgDomain = getOrgDomain(replyToDomain);
          // Reply-To の組織ドメインが Header From と異なり、
          // かつ Reply-To アドレスが Header From アドレスと完全一致でもない場合に警告
          if (replyToOrgDomain !== headerOrgDomain && replyToAddress.toLowerCase() !== headerFromAddress.toLowerCase()) {
            isReplyToMismatch = true;
          }
        }
      }

      // ■ 送信者ドメインのホモグラフ（見た目の偽装）検知
      // 攻撃者は "аpple.com"（キリル文字の а）のような偽ドメインを自分で取得し、
      // SPF/DKIM/DMARC を正しく設定できる。認証・アライメントがすべて成立しても
      // 送信者を誤認させる手口であるため、ドメインの文字そのものを検査する。
      //   - 文字種の混在・全体の置き換え・紛らわしいラテン文字（analyzeDomainHomograph）
      //   - 利用者の信頼済みドメインに似せた別ドメイン（骨格の一致）
      // いずれかに該当すれば determineSecurityStatus でフィッシング判定とする。
      const getOrgDomainFn = window.getOrganizationalDomain || ((d) => d);
      const senderDomainInfo = headerFromAddress.includes('@')
        ? analyzeDomainHomograph(headerFromDomain)
        : { ascii: headerFromDomain, unicode: headerFromDomain, isIdn: false, reasons: [], isDeceptive: false, chars: [] };
      const trustedIndex = buildSkeletonIndex(Array.from(trustedDomains || []).map(d => getOrgDomainFn(domainToAscii(d))));
      const senderLookalikeOf = (headerFromAddress.includes('@') && !(trustedDomains && trustedDomains.has(headerOrgDomain)))
        ? findLookalikeTarget(headerOrgDomain, trustedIndex)
        : null;
      const senderHomograph = {
        ...senderDomainInfo,
        lookalikeOf: senderLookalikeOf,
        isHomograph: senderDomainInfo.isDeceptive || !!senderLookalikeOf
      };

      // ■ Reply-To ドメインのホモグラフ検知
      // 返信先に紛らわしい文字のドメインや、送信者ドメインに似せた別ドメインが
      // 指定されている場合は、返信を攻撃者に誘導する手口の可能性が高い。
      // リレーサービス経由でも返信先の偽装は正当化されないため、ここでは除外しない。
      let replyToHomograph = null;
      const replyToAddrForCheck = replyToAddress || (replyToRaw.match(/<([^>]+)>/)?.[1] || replyToRaw.replace(/^<|>$/g, "")).trim();
      if (replyToAddrForCheck.includes('@')) {
        const replyInfo = analyzeDomainHomograph(replyToAddrForCheck.split('@')[1]);
        const replyOrg = getOrgDomainFn(replyInfo.ascii);
        const replyLookalikeOf = findLookalikeTarget(replyOrg, buildSkeletonIndex([headerOrgDomain]));
        if (replyInfo.isDeceptive || replyLookalikeOf) {
          replyToHomograph = { ...replyInfo, address: replyToAddrForCheck, lookalikeOf: replyLookalikeOf };
        }
      }

      return {
        senderHomograph,
        replyToHomograph,
        envelopeFrom,
        envelopeTo,
        headerFromName,
        headerFromAddress,
        headerFromDomain,
        envelopeFromDomain,
        headerOrgDomain,
        envelopeOrgDomain,
        isDomainAligned,
        isMailingList,
        isDisplayNameSpoofed,
        isReplyToMismatch,
        replyToAddress
      };
    };

    // DKIM-Signature をタグ単位に分解する。h= の値は折り返し（FWS）を含みうるため、
    // 空白をすべて除去してからコロンで分割する。
    // b= の値（Base64）はセミコロンを含まないため、単純な ';' 分割で問題ない
    // RFC 6376 §3.2 のタグリストは "=" の前後にも空白・折り返しを置けるため、タグ名は前後の空白を
    // 除いて読み、値の空白もすべて除去する。ヘッダ全体を正規表現で検索すると、"=" の直後で
    // 折り返したタグを取りこぼすほか、折り返された b= の値の途中にある "a=" 等にも当たりうるため、
    // DKIM-Signature と同じタグリスト形式の ARC-Seal（RFC 8617）もこの関数で読む。
    // 同名のタグが複数ある場合は最初のものを採る。
    const parseSigTags = (sigHeader) => {
      const tags = {};
      for (const part of (sigHeader || "").split(";")) {
        const eq = part.indexOf("=");
        if (eq < 0) continue;
        const name = part.slice(0, eq).trim().toLowerCase();
        if (name && !(name in tags)) tags[name] = part.slice(eq + 1).replace(/\s+/g, "");
      }
      return tags;
    };

    // ■ コメント括弧を考慮したセミコロン分割ヘルパー
    // RFC 8601 では Authentication-Results 中の "(...)" はコメントであり、
    // 括弧内に含まれるセミコロンは構文上のセパレータではない。
    // 例: dkim=pass (2048-bit key; unprotected) header.d=example.com
    //   このようなコメント付き結果を素朴に ';' で分割すると、
    //   "dkim=pass (2048-bit key" と " unprotected) header.d=..." に
    //   分断され、header.d 等の属性が後続セグメントに紛れ込んで
    //   ドメイン抽出やアライメント評価が誤った結果になる。
    // そのため括弧の対応をネストで追いつつトップレベルのセミコロンだけで
    // 分割する専用関数を用いる。
    // Authentication-Results と同じ文法の ARC-Authentication-Results（parseArcChain）でも使う。
    const splitOnTopLevelSemicolons = (str) => {
      if (!str) return [];
      const result = [];
      let depth = 0;
      let current = "";
      for (let i = 0; i < str.length; i++) {
        const ch = str[i];
        if (ch === '(') {
          depth++;
          current += ch;
        } else if (ch === ')') {
          if (depth > 0) depth--;
          current += ch;
        } else if (ch === ';' && depth === 0) {
          result.push(current);
          current = "";
        } else {
          current += ch;
        }
      }
      // 最後のセグメント（末尾セミコロンがない場合の残り）も含める
      result.push(current);
      return result;
    };

    // ■ 認証方式の結果の読み取り
    // splitOnTopLevelSemicolons で分けた 1 区切り（RFC 8601 の resinfo）は「方式名 = 結果」で始まり
    // （方式名の後に "/版番号" が付くこともある）、その後にコメントやプロパティが続く。
    // 方式名は区切りの先頭でだけ読み、区切りの途中は探さない。途中まで探すと、Gmail が書く
    //   arc=pass (i=1 spf=pass spfdomain=example.com dkim=pass dkdomain=example.com dmarc=pass fromdomain=example.com)
    // のように、コメントの中に書かれた ARC の転記内容を SPF・DKIM・DMARC の結果として拾ってしまう。
    // この転記内容は ARC の i=1 を付けた者の申告で、攻撃者が自分のドメインで ARC 署名を付ければ
    // 自由に書けるため、ここから読むと dmarc=fail のなりすましが DMARC pass に見えうる。
    // 区切りの途中を探すと "x-dkim=" のような別の方式名にも一致してしまう問題もある。
    // 戻り値は小文字の結果（区切りがその方式のものでなければ null）。
    const methodResultOf = (segment, method) => {
      const m = (segment || "").match(new RegExp(`^\\s*${method}(?:\\s*/\\s*\\d+)?\\s*=\\s*([a-zA-Z0-9]+)`, "i"));
      return m ? m[1].toLowerCase() : null;
    };

    // =========================================================
    // 2. parseAuthResults - メール認証結果の解析 (authserv-id フィルタリング付き)
    // =========================================================
    // rawHeaderOrder: 生ヘッダを上から順に並べた [{name, value}]（取得できない場合は null）
    const parseAuthResults = (headers, envelope, rawHeaderOrder) => {
      // ■ authserv-id による信頼フィルタリング
      // 最新の Received ヘッダの by ホスト名と Authentication-Results の authserv-id を比較し、
      // 信頼できるヘッダのみを採用する。攻撃者が注入した偽の認証結果を排除するため。
      // ARC-Authentication-Results は独自のチェイン検証機構を持つため、フィルタリング対象外。
      // 名前の照合だけでは偽物を排除できないため、受信境界（detectBoundary）と生ヘッダ上の
      // 位置（selectGenericAR）を併せて確かめ、受信サーバが付けたと言える A-R だけを採用する。
      // A-R の分割（splitOnTopLevelSemicolons）と方式ごとの結果の読み取り（methodResultOf）は
      // parseArcChain と共用するため、parseAuthResults の手前で定義している。

      // ■ 受信境界（境界 MTA）の特定
      // authserv-id 照合と A-R の位置検証に使う「信頼する受信ホスト」を求める。
      // 単純に received[0] の by を採るだけでは、受信プロバイダの構成によって
      // 「最終配送ホップ ≠ 認証（Authentication-Results 付与）ホスト」となり、
      // 正規の A-R が authserv-id 不一致で破棄されてしまう。代表的な2パターン:
      //   - Gmail / Google Workspace: 最上段に内部ハンドオフ
      //       Received: by 2002:<IPv6> with SMTP id ...
      //     を積む（by が IP リテラルで authserv-id になり得ない）。
      //   - Fastmail (messagingengine.com): Cyrus LMTP の内部ホスト
      //       Received: ... by slotpiXXmYY (Cyrus ...) with LMTPA
      //     が最終配送だが、認証は phl-mx-NN.messagingengine.com が実施し
      //     A-R を付与する。間に *.internal / localhost の内部ホップが挟まる。
      // 最上段から下へ、受信側の内部処理と言い切れるホップだけを読み飛ばし、
      // それ以外の最初のホップを境界とする。読み飛ばすのは次のものに限る:
      //   - from 句の無いホップ（Gmail の "Received: by 2002:..." 等の内部ハンドオフ）
      //   - プライベート IP・ループバックからの受信（*.internal / localhost の内部ホップ）
      //   - IP の記録が無いローカルの受け渡し（"from exim by ... with sa-scanned" のように、
      //     from がドットも角括弧も含まない単語だけのもの）
      // 境界の Received は受信側が書いたものであり、それより下は送信者が自由に書ける。
      // IP の読み取れない外部受信の行を読み飛ばすと、送信者が書いた偽の Received を
      // 境界と取り違え、送信者が自作した「境界」と A-R の組を信頼してしまう。
      // そのため境界の候補は「最初の読み飛ばせないホップ」1つに限り、それより下は見ない。
      // 括弧内 IPv6 も IP として扱う: Exchange 系の内部ホップは "(2001:db8::1)" の形で
      // 公開 IPv6 を記録するため、そこが境界になって A-R が照合されなくなるが、
      // 下へ潜って送信者の行を拾うよりは安全側である
      // （Microsoft 365 等は detectProviderRoute で別途ホスト名ベースに境界を特定する）。
      // 戻り値:
      //   host:  境界ホップの by（IP リテラル等で使えない場合は ""）
      //   index: 境界ホップの received 配列上の位置（全ホップが内部処理なら -1）
      const detectBoundary = () => {
        const received = headers["received"] || [];

        // by 句のホスト名は空白・セミコロンに加え "(" の手前で区切る。
        // RFC 5321 の Received 構文ではホスト名の直後に空白なしでコメントを続けられ、
        // 例: "by mfsmax.docomo.ne.jp(DOCOMO Mail Server Ver2.0)"
        // ここを区切らないとホスト名にコメントが混入し、authserv-id 照合に失敗して
        // 受信サーバー自身の正規の Authentication-Results まで信頼対象から外れてしまう。
        const extractBy = (line) => {
          const m = line.match(/\bby\s+([^\s;()]+)/i);
          return m ? m[1].toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "") : "";
        };
        const isIpLiteral = (h) => isIPv4Like(h) || isIPv6Like(h);

        for (let i = 0; i < received.length; i++) {
          const line = received[i];
          const fromMatch = line.match(/\bfrom\s+(.+?)(?=\s+by\s+|;|$)/i);
          if (!fromMatch) continue;
          const fromPart = fromMatch[1].trim();
          const fromIP = extractIPFromReceived(fromPart, true);
          if (fromIP && isPrivateIP(fromIP)) continue;
          const fromHost = fromPart.split(/[\s(]+/)[0];
          // IP の記録が無く、from がドットも角括弧も含まない単語だけのもの（"from exim" /
          // "from mailnull" 等）は、MTA が自身へ渡し直したローカルの受け渡し。
          // 外部からの SMTP 受信では MTA が接続元 IP を必ず記録するため、この形は境界になり得ない。
          // ホスト名だけで IP の無い行（"from mail.example.com by ..."）は、送信者が HELO で
          // 受信側と同じドメインを名乗れるため内部とはみなさず、境界として扱う
          if (!fromIP && !fromPart.includes("[") && /^[A-Za-z][A-Za-z0-9_-]*$/.test(fromHost)) continue;
          const by = extractBy(line);
          return { host: by && !isIpLiteral(by) ? by : "", index: i };
        }
        return { host: "", index: -1 };
      };

      // ■ 汎用経路での A-R の採用（受信プロバイダ固有ルールに該当しない場合）
      // A-R は誰でもメールに書けるため、authserv-id の名前だけでは受信サーバが付けたものと
      // 区別できない。受信サーバが除去するのは自身の authserv-id を名乗る A-R だけで、
      // A-R を付けないサーバや、別の名前を名乗る偽物はそのまま届く。そこで生のヘッダ順序
      // （rawHeaderOrder）で位置を確かめ、受信サーバが付けたと言える A-R だけを信頼する。
      //   名前: authserv-id は境界ホスト名との完全一致のみ（大文字小文字・末尾のドットは無視）。
      //         親ドメインやサブドメインを許すと "com" や "ne.jp" を名乗るだけの偽物が通る。
      //   位置: 境界の Received より上にある、名前の一致する A-R はすべて候補にする。
      //         受信サーバが 1 回の検証結果を複数の A-R に分けて書くことがあるため
      //         （Fastmail は x-ptr / bimi / arc / dkim・dmarc・spf 等を別々の A-R にする）、
      //         1 本に絞ると DKIM や DMARC の結果を取りこぼす。
      //         境界より上に無い場合は、境界の直下（次の Received の手前）で名前の一致する
      //         最初の 1 本だけを候補にする。元メールに埋もれた A-R は使わない。
      //   証拠: 境界より上の A-R は受信後に付与されたもので、送信者は書き込めないため信頼する。
      //         境界の直下は元メール先頭に置かれた偽物とも重なる位置（Gmail 等はここに付与する）
      //         のため、境界より上に同じ authserv-id の ARC-Authentication-Results がある場合
      //         （受信サーバが実際に処理した証跡）に限って信頼する。直下で 2 本目以降を採らないのは、
      //         受信サーバの A-R のすぐ後ろに送信者の偽物が続いていても区別できないため。
      //   内部経路のみ（境界が無い。自己送信等）: 最上段の Received より上にある最初の A-R だけを
      //         信頼する。最上段より上は最終配送側が書いた位置で、送信者は書き込めない。
      //         最上段より上に A-R が無く、Fastmail の組織内配送の経路（detectFastmailMilterHop）が
      //         最上段からたどれた場合は、その Authentication Milter の Received の直下（次の Received の
      //         手前）にある、そのホスト名を名乗る A-R をすべて信頼する。
      //   ヘッダ部の末尾（Hetzner）: 受信時のヘッダを末尾に足す Hetzner の配送（detectHetznerDelivery）に限り、
      //         ヘッダ部の最後の A-R を、その後ろが X-Spam-* と最後の Delivered-To だけで、A-R に書かれた
      //         接続元 IP が外部からの受信の Received の記録と一致する場合に、判定を厳しくする向きにだけ使う
      //         （SPF・DKIM・DMARC のどれにも pass を含まない A-R だけを採用する。pass を含むものは信頼しない）。
      // 生ヘッダが取得できない、または getFull と Received の本数が一致しない場合は信頼しない。
      // 戻り値は getFull 側の該当ヘッダ値の配列（境界より上の場合は複数本になりうる）。

      // ■ Fastmail の組織内配送で認証を行ったホップの特定
      // Fastmail の利用者どうしのメールは、送信から配送まで Fastmail の内部ネットワークだけを通る。
      // Received はすべてプライベート IP・ループバックからの受信になり、detectBoundary は境界を
      // 見つけない（内部経路のみ）。それでも受信時の認証は外部からのメールと同じく
      // <拠点>-mx-<番号>.messagingengine.com の Authentication Milter が行い、次の位置に A-R を書く（上から順）。
      //   Received: from stl-compute-02.internal (stl-compute-02.internal [10.204.2.62])
      //             by slotsi01m71 (Cyrus ...) with LMTPA;                 ← 最終配送
      //   Received: from phl-mx-04 ([10.202.2.203]) by stl-compute-02.internal (LMTPProxy);
      //   Received: from phl-mx-04.messagingengine.com (localhost [127.0.0.1]) by mailmx.phl.internal (Postfix) ...
      //   Received: from mailmx.phl.internal (localhost [127.0.0.1])
      //             by phl-mx-04.messagingengine.com (Authentication Milter) ...;
      //   Authentication-Results: phl-mx-04.messagingengine.com; ...      ← この Received と次の Received の間
      //   Received: from mailfhigh.phl.internal (phl-outbound-01.internal [10.202.2.181]) by mailmx.phl.internal ...
      // 外部からのメールでは、A-R の下の Received が外部からの受信（境界）になるため detectBoundary で足りる。
      // 内部経路のみの場合は、Authentication Milter の Received を探すだけでは偽物を拾いうる。
      // Fastmail の利用者が偽の Received と A-R を自分のメールに含めて送れば、それも内部経路として届くためである。
      // そこで最上段から 1 段ずつたどり、次の条件をすべて満たしたまま到達できた場合に限ってそのホップを特定する。
      //   - 各段の from がプライベート IP・ループバックからの受信である（Fastmail の内部での受け渡し）
      //   - 前段の from と次段の by が同じサーバである（先頭ラベルで比較）。最上段は受信側が書くため
      //     偽造できず、この連続性を保つ限り、送信者が下段に積んだヘッダへ走査が乗り移らない
      //     （送信者のメールが Fastmail に入った段は from 句が無いか、外部の IP を記録しているため、
      //       そこで連続性が途切れる）
      //   - 最後の 3 段が上の並びと一致する。LMTPProxy の段が <拠点>-mx-<番号> から受け取り、
      //     mailmx の段がその FQDN から受け取り、その FQDN の Authentication Milter の段が mailmx から受け取る。
      //     mailmx と Authentication Milter は同じサーバ内の受け渡しで by と from の名前が入れ替わるため、
      //     この 3 段だけは連続性ではなく並びそのものを照合する
      // 戻り値: { host: Authentication Milter のホスト名, index: その Received の位置 }（無ければ index -1）
      const detectFastmailMilterHop = () => {
        const notFound = { host: "", index: -1 };
        const received = headers["received"] || [];
        const normalize = (h) => (h || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
        const firstLabel = (h) => (h || "").split(".")[0];
        const hops = received.map(line => {
          const byMatch = line.match(/\bby\s+([^\s;()]+)/i);
          const fromMatch = line.match(/\bfrom\s+(.+?)(?=\s+by\s+|;|$)/i);
          const fromPart = fromMatch ? fromMatch[1].trim() : "";
          const fromIP = extractIPFromReceived(fromPart, true);
          return {
            by: byMatch ? normalize(byMatch[1]) : "",
            fromHost: normalize(fromPart.split(/[\s(]+/)[0]),
            internal: !!fromIP && isPrivateIP(fromIP),
            milter: /\(Authentication Milter\)/i.test(line)
          };
        });
        const MILTER_HOST = /^[a-z0-9]+-mx-\d+\.messagingengine\.com$/;
        for (let m = 2; m < hops.length; m++) {
          const lmtp = hops[m - 2], mailmx = hops[m - 1], milter = hops[m];
          // 最後の 3 段の並び
          const isTail = milter.milter && MILTER_HOST.test(milter.by) &&
            milter.internal && mailmx.internal && lmtp.internal &&
            milter.fromHost === mailmx.by && firstLabel(mailmx.by) === "mailmx" &&
            mailmx.fromHost === milter.by && lmtp.fromHost === firstLabel(milter.by);
          if (isTail) return { host: milter.by, index: m };
          // 並びに一致しない段は、上から連続した内部の受け渡しでなければならない
          // （ここで途切れたら、それより下は Fastmail が書いたと言えない）
          const hop = hops[m - 2], next = hops[m - 1];
          if (!hop.internal || firstLabel(hop.fromHost) !== firstLabel(next.by)) return notFound;
        }
        return notFound;
      };

      // ■ Hetzner（ウェブホスティングの受信サーバ）による配送の特定
      // Hetzner の受信サーバ www<番号>.your-server.de（Exim）は、authserv-id に自身のホスト名を書くが、
      // 受信時に付けるヘッダを Received の近くではなくヘッダ部の末尾（送信者が書いたヘッダより下）に足す。
      //   Received: from www11.your-server.de by www11.your-server.de with LMTP id ...;     ← 最終配送（IP の記録なし）
      //   Envelope-to: / Delivery-date:
      //   Received: from mail.example.com ([203.0.113.10]) by www11.your-server.de with esmtps ... (Exim ...) ...;
      //   （送信者が書いたヘッダ。From / Subject / DKIM-Signature 等）
      //   X-DKIM-Status: / X-Virus-Scanned:
      //   Authentication-Results: www11.your-server.de; ...                                ← 受信時の検証結果
      //   X-Spam-Score:（迷惑メールと判定した場合は X-Spam-Flag: / X-Spam-Report: も）
      //   Delivered-To:                                                                    ← ヘッダ部の最後
      // 名前は境界ホスト名と一致するので PROVIDER_INGRESS_RULES（名前が一致しないプロバイダ用）の対象ではなく、
      // Fastmail の組織内配送と同じく「名前は一致するが位置が汎用の規則に合わない」場合として selectGenericAR で扱う。
      // ここでは Received の並びだけを確かめ、末尾の A-R の位置の検証は selectGenericAR が生ヘッダ順序で行う。
      //   - 最上段が、同じホスト自身から LMTP で受け取った最終配送である（from と by が同じ名前で、IP の記録が無い）
      //   - その次の段が、同じホストによる外部からの SMTP 受信である（公開 IP を記録し、プロトコルが
      //     smtp / esmtp / esmtps。認証付きの送信受付 esmtpa / esmtpsa は、利用者自身の送信であり
      //     受信時の検証を経ていないため対象にしない）
      // 最上段は受信側が書くため偽造できず、2 段目は最上段と同じホストが受け取った段に限るため、
      // 送信者が下段に積んだ Received をこの並びに見せかけることはできない。
      // 戻り値: { host: 受信サーバのホスト名（この並びでなければ ""）, remoteIP: 外部からの受信の Received が記録した接続元 IP }
      const detectHetznerDelivery = () => {
        const received = headers["received"] || [];
        const notFound = { host: "", remoteIP: "" };
        if (received.length < 2) return notFound;
        const normalize = (h) => (h || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
        const parseHop = (line) => {
          const byMatch = line.match(/\bby\s+([^\s;()]+)/i);
          const fromMatch = line.match(/\bfrom\s+(.+?)(?=\s+by\s+|;|$)/i);
          const fromPart = fromMatch ? fromMatch[1].trim() : "";
          return {
            by: byMatch ? normalize(byMatch[1]) : "",
            fromHost: normalize(fromPart.split(/[\s(]+/)[0]),
            fromIP: extractIPFromReceived(fromPart, true)
          };
        };
        const delivery = parseHop(received[0]);
        const ingress = parseHop(received[1]);
        const host = delivery.by;
        if (!/^www\d+\.your-server\.de$/.test(host)) return notFound;
        if (delivery.fromHost !== host || delivery.fromIP || !/\bwith\s+LMTP\b/i.test(received[0])) return notFound;
        // SMTPUTF8 のメールでは Exim がプロトコル名の前に "utf8" を付ける（utf8esmtps 等）
        if (ingress.by !== host || !ingress.fromIP || isPrivateIP(ingress.fromIP) ||
            !/\bwith\s+(?:utf8)?e?smtps?\b/i.test(received[1])) return notFound;
        return { host, remoteIP: ingress.fromIP.toLowerCase() };
      };

      const selectGenericAR = (boundary, regularAuth) => {
        if (!Array.isArray(rawHeaderOrder) || regularAuth.length === 0) return [];
        const squash = (s) => (s || "").replace(/\s+/g, " ").trim();
        const normalizeId = (s) => (s || "").toLowerCase().replace(/\.$/, "");
        const idOf = (v) => normalizeId(splitOnTopLevelSemicolons(v)[0].trim());
        const receivedRaw = [];
        rawHeaderOrder.forEach((h, i) => { if (h.name === "received") receivedRaw.push(i); });
        if (receivedRaw.length === 0 || receivedRaw.length !== (headers["received"] || []).length) return [];
        const toFullValue = (rawValue) => regularAuth.find(h => squash(h) === squash(rawValue));
        const isAR = (h) => h.name === "authentication-results";

        if (boundary.index < 0) {
          const k = rawHeaderOrder.findIndex((h, i) => i < receivedRaw[0] && isAR(h));
          if (k >= 0) {
            const full = toFullValue(rawHeaderOrder[k].value);
            return full ? [full] : [];
          }
          // Fastmail の組織内配送: Authentication Milter の Received の直下で、そのホスト名を名乗る A-R をすべて採る
          // （Fastmail は 1 回の検証結果を複数の A-R に分けて書く）。対応の取れないものがあれば全体を信頼しない
          const milter = detectFastmailMilterHop();
          if (milter.index < 0) return [];
          const zoneStart = receivedRaw[milter.index];
          const zoneEnd = milter.index + 1 < receivedRaw.length ? receivedRaw[milter.index + 1] : rawHeaderOrder.length;
          const zone = rawHeaderOrder.filter((h, i) => i > zoneStart && i < zoneEnd && isAR(h) && idOf(h.value) === milter.host)
            .map(h => toFullValue(h.value));
          return zone.length > 0 && zone.every(Boolean) ? zone : [];
        }
        if (!boundary.host) return [];
        const boundaryRaw = receivedRaw[boundary.index];
        const isBoundaryAR = (h) => isAR(h) && idOf(h.value) === boundary.host;

        // 境界より上: 名前の一致するものをすべて採用する。
        // getFull 側に対応するヘッダが見つからないものが 1 本でもあれば、生ヘッダとの対応が
        // 取れていないため全体を信頼しない（安全側）
        const above = rawHeaderOrder.filter((h, i) => i < boundaryRaw && isBoundaryAR(h)).map(h => toFullValue(h.value));
        if (above.length > 0) return above.every(Boolean) ? above : [];

        // Hetzner の配送（detectHetznerDelivery）: ヘッダ部の末尾にある A-R を、判定を厳しくする向きにだけ使う。
        // Hetzner は自身のヘッダを送信者のヘッダより後ろに足すため、送信者が書いた偽の A-R の後ろには
        // Hetzner の X-Virus-Scanned や A-R が続き、偽物が「最後の A-R」になることも、その後ろが
        // X-Spam-* と Delivered-To だけになることもない。次のすべてを満たすものを Hetzner の A-R の候補とする。
        //   - ヘッダ部の最後が Delivered-To である（Hetzner が配送時に最後に足す。送信者のヘッダに別の
        //     Delivered-To が残っていても構わない。Gmail 等から自動転送されたメールには元の配送先の
        //     Delivered-To が残るが、それは Hetzner の足したヘッダより上にあり、末尾の検証に影響しない）
        //   - 最後の A-R が外部からの受信の Received より下にあり、境界ホスト名を名乗っている
        //   - その A-R と最後の Delivered-To の間にあるのは X-Spam-* だけである
        //   - その A-R の smtp.remote-ip が、外部からの受信の Received が記録した接続元 IP と一致する
        //     （Hetzner は両方を同じ接続の記録から書く。Received は受信側が書くため偽造できず、
        //       別のメールの A-R の使い回しや、どの IP から出るかを送信者が選べない送信基盤
        //       （大手メールサービスの送信プール等）を経由した偽物はここで外れる）
        // この位置には、受信時にしか決まらない値（キュー ID 等）との照合が無い。Hetzner が受信時のヘッダを
        // 何も足さず、送信者が自分の接続元 IP を知っている場合には、送信者が末尾に書いた A-R を区別できない。
        // 「受信サーバは必ず自身の A-R を足す」という前提だけでは信頼しないのが汎用の規則の考え方であり
        // （境界の直下の A-R に ARC-AR の証跡を求めるのと同じ）、この位置の pass を認証成功の根拠にはしない。
        // そこで候補の A-R は、SPF・DKIM・DMARC のどの結果にも pass を含まない場合に限って採用する。
        // 偽物を書く者が fail や none を名乗っても得るものは無いため、採用しても判定が緩むことはなく、
        // Hetzner が記録した fail（なりすましの検出）を捨てずに判定へ反映できる。
        // pass を 1 つでも含む A-R は信頼せず、従来どおり「報告・未検証」として表示するにとどめる
        // （転送で SPF だけ fail し DKIM・DMARC が pass したメールを、fail だけ拾って赤にしないためでもある）。
        // 満たさない場合は下の汎用の規則に進む（この並びでは境界の直下に A-R が無いため、信頼しない結果になる）
        const hetzner = boundary.index === 0 ? detectHetznerDelivery() : { host: "", remoteIP: "" };
        if (hetzner.host && hetzner.host === boundary.host) {
          const last = rawHeaderOrder.length - 1;
          const k = rawHeaderOrder.reduce((found, h, i) => (isAR(h) ? i : found), -1);
          const remoteIP = k >= 0 ? rawHeaderOrder[k].value.match(/\bsmtp\.remote-ip\s*=\s*([^;\s()]+)/i) : null;
          const isTailAR = k > receivedRaw[1] && isBoundaryAR(rawHeaderOrder[k]) &&
            rawHeaderOrder[last].name === "delivered-to" &&
            rawHeaderOrder.slice(k + 1, last).every(h => h.name.startsWith("x-spam-")) &&
            !!remoteIP && remoteIP[1].toLowerCase().replace(/^\[|\]$/g, "") === hetzner.remoteIP;
          if (isTailAR) {
            const full = toFullValue(rawHeaderOrder[k].value);
            const claimsPass = !!full && splitOnTopLevelSemicolons(full).slice(1)
              .some(m => ["spf", "dkim", "dmarc"].some(method => methodResultOf(m, method) === "pass"));
            return full && !claimsPass ? [full] : [];
          }
        }

        // 境界の直下: 最初の 1 本だけを、境界より上に同名の ARC-AR がある場合に限って採用する
        const zoneEnd = boundary.index + 1 < receivedRaw.length ? receivedRaw[boundary.index + 1] : rawHeaderOrder.length;
        const k = rawHeaderOrder.findIndex((h, i) => i > boundaryRaw && i < zoneEnd && isBoundaryAR(h));
        if (k < 0) return [];
        const arcAbove = rawHeaderOrder.some((h, i) => i < boundaryRaw && h.name === "arc-authentication-results" &&
          idOf(h.value.replace(/^\s*i\s*=\s*\d+\s*;\s*/i, "")) === boundary.host);
        if (!arcAbove) return [];
        const full = toFullValue(rawHeaderOrder[k].value);
        return full ? [full] : [];
      };

      // authserv-id を持たない A-R か（先頭セグメントが "method=result" の形をしている）
      const lacksAuthServId = (h) => /^\s*[a-z][a-z0-9-]*\s*=/i.test(splitOnTopLevelSemicolons(h)[0]);

      // A-R の authserv-id（小文字化し、後ろに付く版番号 authres-version を除いたもの）
      const authServIdOf = (h) => splitOnTopLevelSemicolons(h)[0].trim().toLowerCase().replace(/\s+\d+$/, "");

      // プロバイダが付与した形式の A-R か（PROVIDER_INGRESS_RULES の providerAuthServId で判定）
      // providerAuthServId が配列の場合は、いずれかの書式に当てはまればよい
      const isProviderAR = (rule, h) => [].concat(rule.providerAuthServId).some(id => id === null
        ? lacksAuthServId(h)
        : authServIdOf(h) === id);

      // ■ プロバイダ受信経路の判定
      // 「最上段から連続するプロバイダ内部ホップをたどり、外部から受信境界に入ったホップに
      // 到達できた場合のみ」そのホストを受信境界として特定する。
      //   - 最上段 Received は実際の受信側が書くため外部から偽造できない。
      //   - 前段の from と次段の by が同一サーバ（先頭ラベル一致）である連続性を要求し、
      //     攻撃者が下段に積んだ偽の Received へ走査が乗り移らないようにする。
      //     （EOP は from に *.prod.outlook.com、by に *.mail.protection.outlook.com という
      //       別名を用いるため、FQDN 全体ではなくサーバ名である先頭ラベルで比較する）
      // 戻り値:
      //   rule:         最上段がこのプロバイダだった場合の定義（該当なしは null）
      //   ingressHost:  外部→受信境界のホップの by（見つからなければ ""）
      //   ingressIndex: そのホップの received 配列上の位置（見つからなければ -1）
      //   internalOnly: 全経路がプロバイダ内部で完結（組織内配送）していれば true
      const detectProviderRoute = () => {
        const result = { rule: null, ingressHost: "", ingressIndex: -1, internalOnly: false };
        const received = headers["received"] || [];
        if (received.length === 0) return result;

        const getOrgDomain = window.getOrganizationalDomain || ((d) => d);
        const firstLabel = (h) => (h || "").split(".")[0];
        const normalize = (h) => h.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
        const hops = received.map(line => {
          // ホスト名の直後に空白なしで続くコメント "host(...)" を含めないよう "(" でも区切る
          const byMatch = line.match(/\bby\s+([^\s;()]+)/i);
          const fromMatch = line.match(/\bfrom\s+(.+?)(?=\s+by\s+|;|$)/i);
          const fromHost = fromMatch ? fromMatch[1].trim().split(/[\s(]+/)[0] : "";
          return {
            by: byMatch ? normalize(byMatch[1]) : "",
            fromHost: normalize(fromHost),
            // 同一ホストへの自己再投入（Exim がスパムスキャン後に記録する
            //   "from mailnull by mxin016.mail.hostpoint.ch with local_accounts_spamscanned"）。
            // from がドットを含まないローカルユーザー名で、IP の記録が無く、プロトコルが local* のもの
            localHandoff: !!fromHost && !fromHost.includes(".") &&
                          !extractIPFromReceived(line) && /\bwith\s+local\w*/i.test(line)
          };
        });

        // 最上段の受信ホストからプロバイダを特定する
        const rule = findProviderRule(hops[0].by);
        if (!rule) return result;
        result.rule = rule;
        const isProviderHost = (h) => !!h && rule.orgDomains.includes(getOrgDomain(h));

        for (let i = 0; i < hops.length; i++) {
          const hop = hops[i];
          // 受信ホストがプロバイダでなくなった時点でプロバイダの受信経路ではない
          if (!isProviderHost(hop.by)) return result;
          // 前段の送信元と、このホップの受信ホストが同一サーバでなければ連続性が途切れている
          if (i > 0 && firstLabel(hops[i - 1].fromHost) !== firstLabel(hop.by)) return result;
          // 自己再投入ホップは、同じサーバが受信済みのメールを自身へ渡し直したもの。
          // 送信元を自分自身とみなして走査を続け、次段にも同じサーバの Received を求める。
          // 最上段から連続した走査でしか到達しないため、送信者が下段に積んだヘッダは対象にならない
          if (rule.localReinjection && hop.localHandoff) {
            hop.fromHost = hop.by;
            continue;
          }
          // 同一サーバが自身から受け取ったホップ（from X by X）は組織内での送信受付の起点。
          // これより下段はクライアントが送信時に含めた任意のヘッダであり信頼できないため、
          // ここで走査を打ち切り、組織内で発生した配送として扱う。
          // （内部の送信者が偽の受信境界ホップを下段に積んで境界を詐称することを防ぐ）
          if (firstLabel(hop.fromHost) === firstLabel(hop.by)) {
            result.internalOnly = true;
            return result;
          }
          if (!isProviderHost(hop.fromHost)) {
            // プロバイダ外から受信したホップ。受信境界ホストであれば境界として採用する。
            // それ以外（SMTP AUTH による送信受付等）は境界として扱わない。
            if (rule.ingress.test(hop.by)) {
              result.ingressHost = hop.by;
              result.ingressIndex = i;
            }
            return result;
          }
        }
        // 外部から入ったホップが一つも無く、全経路がプロバイダ内部で連続している
        result.internalOnly = true;
        return result;
      };

      // ■ 生ヘッダ順序による A-R 付与位置の検証
      // getFull のヘッダはヘッダ名ごとにまとめられ、異なるヘッダ間の前後関係が失われる。
      // そこで生のヘッダ順（rawHeaderOrder: [{name, value}]、上から順）を用いて、
      // 採用候補の A-R がプロバイダの付与位置（rule.arPlacement）にあることを確かめる。
      //   "above": 受信境界の Received より上。受信境界より上のヘッダは受信後に
      //            プロバイダが付与したものであり、元メールに注入された偽の A-R は
      //            必ず受信境界より下に位置するため、プロバイダが A-R の付与や偽 A-R の
      //            除去を行わなかった場合でも偽物を採用しない。
      //   "below": 受信境界の Received の直下（次の Received より前）。この位置は元メール
      //            先頭に置かれた偽 A-R とも重なるため、キュー ID の一致（rule.queueIdHeader）
      //            でプロバイダが実際に処理したことを併せて確かめる。プロバイダの milter は
      //            自身の A-R を元メールのヘッダより上に挿入するため、処理済みであれば
      //            直下で最初に現れる A-R がプロバイダのものになる。
      // 生ヘッダが得られない・内容が getFull と一致しない場合は信頼しない（安全側）。
      const isProviderARPlaced = (rule, candidateAR, ingressIndex) => {
        if (!Array.isArray(rawHeaderOrder) || ingressIndex < 0) return false;
        const squash = (s) => (s || "").replace(/\s+/g, " ").trim();

        if (rule.queueIdHeader) {
          // キュー ID ヘッダはちょうど1本で、受信境界の Received の "id" と一致すること
          // （送信者が同名ヘッダを含めていれば2本以上になり、不一致として扱う）
          const queueIds = headers[rule.queueIdHeader] || [];
          const ingressId = ((headers["received"] || [])[ingressIndex] || "").match(/\bid\s+([A-Za-z0-9]+)/i);
          if (queueIds.length !== 1 || !ingressId || squash(queueIds[0]) !== ingressId[1]) return false;
        }

        let receivedSeen = 0;
        let pastIngress = false;
        for (const h of rawHeaderOrder) {
          if (h.name === "received") {
            // "below": 受信境界の直下で A-R が現れないまま次の Received に達した
            if (pastIngress) return false;
            if (receivedSeen === ingressIndex) {
              // "above": 受信境界の Received に到達するまでに A-R が現れなかった
              if (rule.arPlacement === "above") return false;
              pastIngress = true;
            }
            receivedSeen++;
            continue;
          }
          if (h.name === "authentication-results") {
            // 付与位置で最初に現れた A-R が候補と同一であること
            if (rule.arPlacement === "above" || pastIngress) return squash(h.value) === squash(candidateAR);
            // "below" で受信境界より上に A-R がある場合、最上段の候補は境界直下のものではない
            return false;
          }
        }
        return false;
      };

      const providerRoute = detectProviderRoute();
      const boundary = providerRoute.ingressHost ? null : detectBoundary();
      const lastReceivedBy = providerRoute.ingressHost || boundary.host;
      const regularAuth = headers["authentication-results"] || [];

      // 通常の Authentication-Results のみ authserv-id でフィルタリング
      // ARC-Authentication-Results は暗号学的検証なしでは偽造可能なため、
      // 本判定からは除外し、ARC カード表示（parseArcChain）のみで利用する
      // （汎用経路で境界より上にある ARC-AR を「受信サーバが処理した証跡」として参照するのみ）。
      // プロバイダの受信経路が特定できた場合は、authserv-id による照合を行わない。
      // これらのプロバイダの authserv-id は受信境界のホスト名と異なるため、境界のホスト名を
      // authserv-id に名乗る A-R はプロバイダが付与したものではなく、送信者が元メールに
      // 仕込んだ偽物でしかありえない（プロバイダは自身の authserv-id を名乗る A-R しか
      // 除去しないため、偽物はそのまま届く）。下の位置検証を経た A-R だけを信頼する。
      // それ以外は selectGenericAR で、名前の完全一致と生ヘッダ上の位置を確かめたものだけを信頼する。
      let trustedRegular = providerRoute.ingressHost ? [] : selectGenericAR(boundary, regularAuth);
      let authHeaders = trustedRegular;

      // ■ プロバイダが付与した A-R の採用
      // 受信境界が特定でき、最上段の A-R がそのプロバイダの形式であり、
      // かつ生ヘッダ上でプロバイダの付与位置にある（isProviderARPlaced）場合に限り、
      // その1本だけをプロバイダが付与したものとして信頼する。
      // 下段にある A-R（元メールに含まれていたもの）は対象にしない。
      // authserv-id を持たない形式（Microsoft 365）は、既存パーサが先頭セグメントを
      // authserv-id として読み飛ばすため、境界ホスト名を authserv-id として補って渡す。
      if (providerRoute.ingressHost && regularAuth.length > 0 &&
          isProviderAR(providerRoute.rule, regularAuth[0]) &&
          isProviderARPlaced(providerRoute.rule, regularAuth[0], providerRoute.ingressIndex)) {
        trustedRegular = [regularAuth[0]];
        authHeaders = lacksAuthServId(regularAuth[0])
          ? [`${providerRoute.ingressHost}; ${regularAuth[0]}`]
          : [regularAuth[0]];
      }

      // セミコロンで区切ってメソッド単位に分割し、認証タイプのステータスを抽出
      // 分割は splitOnTopLevelSemicolons を用い、コメント括弧内のセミコロンを保護する。
      // 任意のヘッダ群を対象に取れるよう汎用化し、信頼済み A-R 以外
      // （authserv-id 不一致で除外したものや ARC-AR）の報告値抽出にも再利用する。
      const statusFromHeaderList = (headerList, type) => {
        for (const h of headerList) {
          const methods = splitOnTopLevelSemicolons(h).slice(1);
          for (const m of methods) {
            // 方式名は区切りの先頭でだけ読む（コメント内の ARC 転記等を拾わないため。methodResultOf 参照）
            const result = methodResultOf(m, type);
            if (result) return result;
          }
        }
        return "none";
      };
      const parseAuthStatus = (type) => statusFromHeaderList(authHeaders, type);

      // ■ 複数 DKIM 署名への対応
      // メールによっては複数の DKIM 署名があり、一部は pass・一部は fail のことがある。
      // 全結果を個別に収集し、集約ステータスと署名ごとの結果リストの両方を返す。
      const parseDkimResults = () => {
        const results = [];
        // 重複排除用: "status|domain" の組み合わせを記録
        const seen = new Set();
        // pass した署名の (domain, selector) を重複排除前の状態で保持する。
        // 同一ドメインでセレクタ違いの署名を区別する必要がある署名範囲（h=）の評価に用いる
        const passed = [];

        for (const h of authHeaders) {
          // コメント括弧 "(2048-bit key; unprotected)" 等に含まれるセミコロンを
          // 境界として扱わないため splitOnTopLevelSemicolons を使う。
          // これにより header.d= 等の属性がセグメントから漏れない。
          const methods = splitOnTopLevelSemicolons(h).slice(1);
          for (const m of methods) {
            // DKIM の区切りかどうかは先頭の方式名で判定する（methodResultOf 参照）
            const status = methodResultOf(m, "dkim");
            if (status) {
              // 各DKIM署名の d= ドメインを抽出。なければ i= から取得
              // RFC 8601 の文法では "=" の前後に CFWS（空白・折り返し）を置けるため、
              // プロパティ値の抽出では "=" の前後の空白を許す。GMX は "smtp.mailfrom=" の直後で
              // 折り返して値を次の行に書く（展開後は "smtp.mailfrom= user@example.net" になる）。
              const dMatch = m.match(/header\.d\s*=\s*([^;\s()]+)/i);
              let domain = dMatch ? dMatch[1].replace(/^[@"']|["']$/g, '') : "";
              if (!domain) {
                // header.i=@domain or header.i=user@domain からドメイン部分を取得
                const iMatch = m.match(/header\.i\s*=\s*([^;\s()]+)/i);
                if (iMatch) {
                  let ival = iMatch[1].replace(/["']/g, '');
                  domain = ival.includes('@') ? ival.split('@').pop() : ival;
                }
              }
              // DKIM セレクター (header.s=) を抽出: デバッグやDNS確認時に有用
              const sMatch = m.match(/header\.s\s*=\s*([^;\s()]+)/i);
              const selector = sMatch ? sMatch[1].replace(/["']/g, '') : "";
              if (status === "pass" && domain) passed.push({ domain, selector });

              // Authentication-Results と ARC-Authentication-Results に
              // 同じ署名結果が記録されることがあるため、status+domain で重複排除
              // セレクタも鍵に含め、同一ドメインでセレクタの異なる署名は別々に表示する
              // （1 つにまとめると、署名ごとの警告がどの署名のものか分からなくなるため）
              const key = `${status}|${domain.toLowerCase()}|${selector.toLowerCase()}`;
              if (seen.has(key)) continue;
              seen.add(key);

              results.push({
                status: status,
                domain: domain,
                selector: selector,
                segment: m
              });
            }
          }
        }

        // 集約: 1つでも pass なら pass
        let aggregated = "none";
        if (results.length > 0) {
          if (results.some(r => r.status === "pass")) aggregated = "pass";
          else if (results.some(r => r.status === "fail")) aggregated = "fail";
          else aggregated = results[0].status;
        }

        return { aggregated, results, passed };
      };

      // 認証タイプに関連する詳細情報(ドメイン, IP等)を構造化データとして抽出する
      const extractDetail = (type) => {
        if (type === 'spf') {
          let domain = "";
          let ip = "";
          let rawSegment = "";

          for (const h of authHeaders) {
            const methods = splitOnTopLevelSemicolons(h).slice(1);
            for (const m of methods) {
              if (!methodResultOf(m, "spf")) continue;
              rawSegment = m.trim();

              // smtp.mailfrom
              // "=" の直後で折り返す形式（GMX 等）でも値を取れるよう、"=" の前後の空白を許す
              const mailfromMatch = m.match(/smtp\.mailfrom\s*=\s*([^;\s()]+)/i);
              if (mailfromMatch) {
                const fromStr = mailfromMatch[1].replace(/^["'<]|["'>]$/g, '');
                domain = fromStr.includes('@') ? fromStr.split('@')[1] : fromStr;
              } else {
                const domainOfMatch = m.match(/domain of ([^;\s()]+)/i);
                if (domainOfMatch) {
                  const fromStr = domainOfMatch[1].replace(/^["'<]|["'>]$/g, '');
                  domain = fromStr.includes('@') ? fromStr.split('@')[1] : fromStr;
                }
              }

              // IP
              // "sender IP is x.x.x.x" は Exchange Online のコメント表記
              const ipMatch = m.match(/designates\s+([a-fA-F0-9.:]+)\s+as\s+permitted\s+sender/i) ||
                              m.match(/client-ip\s*=\s*([a-fA-F0-9.:]+)/i) ||
                              m.match(/smtp\.remote-ip\s*=\s*([a-fA-F0-9.:]+)/i) ||
                              m.match(/sender\s+IP\s+is\s+([a-fA-F0-9.:]+)/i);
              if (ipMatch) ip = ipMatch[1];

              if (domain || ip) return { domain, ip, rawSegment };
            }
          }
          return { domain, ip, rawSegment };
        }

        if (type === 'dkim') {
          const domains = new Set();

          for (const h of authHeaders) {
            const methods = splitOnTopLevelSemicolons(h).slice(1);
            for (const m of methods) {
              if (!methodResultOf(m, "dkim")) continue;

              const domainRegex = /header\.(?:d|i)\s*=\s*([^;\s()]+)/ig;
              let match;
              while ((match = domainRegex.exec(m)) !== null) {
                let dkimDomain = match[1].replace(/["']/g, '');
                if (dkimDomain.includes('@')) dkimDomain = dkimDomain.split('@')[1];
                if (dkimDomain) domains.add(dkimDomain);
              }
            }
          }

          return { domains: Array.from(domains) };
        }

        if (type === 'dmarc') {
          let domain = "";
          let policy = "";
          let rawSegment = "";

          for (const h of authHeaders) {
            const methods = splitOnTopLevelSemicolons(h).slice(1);
            for (const m of methods) {
              if (!methodResultOf(m, "dmarc")) continue;
              rawSegment = m.trim();

              const domainMatch = m.match(/header\.from\s*=\s*([^;\s()]+)/i);
              if (domainMatch) domain = domainMatch[1].replace(/["']/g, '');

              // p= (ポリシー) - sp= / pct= との誤マッチ防止
              const policyMatch = m.match(/(?:^|[\s(])p=([a-zA-Z]+)/i);
              if (policyMatch) policy = policyMatch[1].toLowerCase();
              // p= のコメントが無い場合は RFC 7489 で登録された policy.dmarc プロパティを使う
              // （GMX 等が "dmarc=pass header.from=... policy.dmarc=none" の形で記録する）。
              // こちらは sp= / pct= の適用後に評価されたポリシーのため、公開値 p= がある場合はそれを優先する
              else {
                const evaluatedMatch = m.match(/\bpolicy\.dmarc\s*=\s*([a-zA-Z]+)/i);
                if (evaluatedMatch) policy = evaluatedMatch[1].toLowerCase();
              }
            }
          }
          return { domain, policy, rawSegment };
        }

        return {};
      };

      // ■ SPF/DKIM アライメントの個別評価
      // DMARCはSPFアライメントとDKIMアライメントを別々に評価する（RFC 7489）。
      // SPFドメイン(smtp.mailfrom)とDKIM署名ドメイン(header.d)を
      // それぞれヘッダFromの組織ドメインと比較する。
      const evaluateAlignment = (spfDetail, dkimSignatures, headerOrgDomain, spfStatus, dkimStatus) => {
        const getOrgDomain = window.getOrganizationalDomain || ((d) => d);

        // SPF アライメント: smtp.mailfrom のドメインと Header From の組織ドメインを比較
        // SPF が pass でない場合、ドメインが一致していてもアライメント成立とはみなさない
        let spfAligned = false;
        if (spfStatus === "pass" && spfDetail.domain) {
          // ヘッダ From 側と同じく ASCII 表記（Punycode）にそろえて比較する
          const spfOrgDomain = getOrgDomain(domainToAscii(spfDetail.domain));
          spfAligned = (spfOrgDomain === headerOrgDomain);
        }

        // DKIM アライメント: pass した署名のドメインのみを対象に評価する。
        // fail した署名のドメインが Header From と一致していてもアライメント成立とはみなさない。
        // （例: pass=trusted.com, fail=attacker.com の場合、attacker.com は無視する）
        let dkimAligned = false;
        if (dkimStatus === "pass") {
          const passedDomains = (dkimSignatures || [])
            .filter(sig => sig.status === "pass" && sig.domain)
            .map(sig => sig.domain);
          for (const d of passedDomains) {
            const dkimOrgDomain = getOrgDomain(domainToAscii(d));
            if (dkimOrgDomain === headerOrgDomain) {
              dkimAligned = true;
              break;
            }
          }
        }

        return { spfAligned, dkimAligned };
      };

      let spfStatus = parseAuthStatus("spf");
      const dkimResult = parseDkimResults();
      const dmarcStatus = parseAuthStatus("dmarc");

      let spfDetail = extractDetail("spf");
      const dkimDetail = extractDetail("dkim");
      const dmarcDetail = extractDetail("dmarc");

      // ■ Received-SPF フォールバック
      // Authentication-Results に SPF 結果がない場合（古いMTAなど）、
      // Received-SPF ヘッダから SPF ステータスとドメイン・IPを取得する
      // Received-SPF も送信者が自由に書けるため、受信側が書いたと言える位置のものだけを使う。
      // 受信境界の Received より上（内部経路のみの場合は最上段の Received より上）にある
      // 最初の Received-SPF に限る。生ヘッダが取得できない場合は補完しない（安全側）。
      const pickReceivedSpf = () => {
        if (!Array.isArray(rawHeaderOrder)) return "";
        const receivedRaw = [];
        rawHeaderOrder.forEach((h, i) => { if (h.name === "received") receivedRaw.push(i); });
        if (receivedRaw.length === 0 || receivedRaw.length !== (headers["received"] || []).length) return "";
        const recvIndex = providerRoute.ingressHost ? providerRoute.ingressIndex : Math.max(boundary.index, 0);
        const k = rawHeaderOrder.findIndex((h, i) => i < receivedRaw[recvIndex] && h.name === "received-spf");
        return k >= 0 ? rawHeaderOrder[k].value : "";
      };
      if (spfStatus === "none") {
        const spfLine = pickReceivedSpf();
        if (spfLine) {
          // ステータス: ヘッダの先頭単語 (例: "pass identity=mailfrom;")
          const statusMatch = spfLine.match(/^\s*(pass|fail|softfail|neutral|temperror|permerror|none)/i);
          if (statusMatch) {
            spfStatus = statusMatch[1].toLowerCase();
            // ドメイン: envelope-from="user@domain.com" から抽出
            // Received-SPF の key-value-pair も "=" の前後に CFWS を置けるため（RFC 7208）、空白を許す
            const envFromMatch = spfLine.match(/envelope-from\s*=\s*["']?([^"';\s]+)/i);
            let domain = "";
            if (envFromMatch) {
              const fromStr = envFromMatch[1].replace(/["'>]/g, '');
              domain = fromStr.includes('@') ? fromStr.split('@')[1] : fromStr;
            }
            // IP: client-ip=x.x.x.x から抽出
            const ipMatch = spfLine.match(/client-ip\s*=\s*([a-fA-F0-9.:]+)/i);
            const ip = ipMatch ? ipMatch[1] : spfDetail.ip;
            spfDetail = { domain: domain || spfDetail.domain, ip: ip };
          }
        }
      }

      // SPF/DKIM アライメントの個別評価結果（pass した署名のドメインのみで判定）
      const alignment = evaluateAlignment(spfDetail, dkimResult.results, envelope.headerOrgDomain, spfStatus, dkimResult.aggregated);

      // ■ DKIM 署名範囲（h= タグ）の評価
      // DKIM 署名が保証するのは本文と h= に列挙されたヘッダだけで、署名対象外のヘッダは
      // 署名を壊さずに誰でも差し替え・追加できる。正規の署名付きメールを入手した第三者が
      // 件名や Content-Type（本文の MIME 構造をどう解釈するか）だけを書き換えて別の宛先へ
      // 再送する「DKIM リプレイ」では、From と署名ドメインが一致したまま DMARC も pass するため、
      // 認証結果だけでは正規メールと区別できない。
      // RFC 6376 が署名を必須とするのは From のみだが、5.4.1 は Subject・Reply-To 等の
      // 署名を推奨し、MIME ヘッダの署名も強く勧めている。
      // From とアラインして pass した署名を対象に、改ざんされると受信者に実害が出るヘッダを調べる。
      //   blocking:     Subject。署名付きメールを 1 通入手するだけで、前提条件なしに件名を
      //                 差し替えて再送できる。判定（グリーン阻害）に用いる。
      //   always:       Subject / Content-Type。受信者が目にする件名と本文の解釈を決めるヘッダ。
      //                 メールに存在しない場合でも署名対象（オーバーサイン）に含まれていなければ
      //                 第三者が後から追加できるため、存在の有無に関わらず署名を求める。
      //                 Content-Type の差し替えで本文を別の内容として表示させるには、本文中に
      //                 攻撃者が入力した文字列（フォーム入力の転記等）が含まれている必要があり、
      //                 その前提はヘッダから判断できない。また Gmail 等の大手サービスも署名しない
      //                 ことが多く、判定に用いると正規メールの大半がグリーンを失うため、
      //                 DKIM カード内の管理者向け警告に留める。
      //   when present: Reply-To。返信先を攻撃者へ誘導できるヘッダで、メールに存在するのに
      //                 署名対象外の場合のみ報告する（存在しない Reply-To のオーバーサインまでは
      //                 正規の送信基盤でもほとんど行われていないため問わない）。
      // Date・To・Cc・MIME-Version 等の未署名は、差し替えても受信者の判断を直接誤らせないため報告しない。
      const SIGNED_HEADER_LABELS = {
        "subject": "Subject",
        "content-type": "Content-Type",
        "reply-to": "Reply-To"
      };
      const BLOCKING_SIGNED_HEADERS = ["subject"];
      const ALWAYS_SIGNED_HEADERS = ["subject", "content-type"];
      const SIGNED_WHEN_PRESENT_HEADERS = ["reply-to"];

      const evaluateSignedHeaderCoverage = () => {
        const getOrgDomain = window.getOrganizationalDomain || ((d) => d);
        const normalizeDomain = (d) => domainToAscii((d || "").replace(/\.$/, "")).toLowerCase();

        // DKIM-Signature のタグは parseSigTags（parseAuthResults の手前で定義）で読む
        const signatures = (headers["dkim-signature"] || []).map(h => {
          const t = parseSigTags(h);
          return {
            domain: normalizeDomain(t.d),
            selector: (t.s || "").toLowerCase(),
            signed: new Set((t.h || "").toLowerCase().split(":").filter(Boolean))
          };
        });

        const warnings = [];
        let alignedPassCount = 0;
        let coveredPassCount = 0;
        const seenSig = new Set();

        for (const p of dkimResult.passed) {
          const passDomain = normalizeDomain(p.domain);
          if (getOrgDomain(passDomain) !== envelope.headerOrgDomain) continue;
          const passSelector = (p.selector || "").toLowerCase();

          // A-R の header.s があればセレクタまで一致する署名に絞る。
          // 記録が無い場合は同一ドメインの全署名が候補となり、どれが pass したか
          // 特定できないため、全候補が blocking ヘッダを覆っている場合のみ「覆われている」とみなす
          const matches = signatures.filter(sig =>
            sig.domain === passDomain && (!passSelector || sig.selector === passSelector));
          // DKIM-Signature ヘッダが見当たらない（経路上で除去された等）場合は判断材料が無いため評価しない
          if (matches.length === 0) continue;
          alignedPassCount++;

          let allCovered = true;
          for (const sig of matches) {
            const blocking = BLOCKING_SIGNED_HEADERS.some(name => !sig.signed.has(name));
            if (blocking) allCovered = false;

            const sigKey = `${sig.domain}|${sig.selector}`;
            if (seenSig.has(sigKey)) continue;
            seenSig.add(sigKey);
            const missing = ALWAYS_SIGNED_HEADERS.filter(name => !sig.signed.has(name))
              .concat(SIGNED_WHEN_PRESENT_HEADERS.filter(name =>
                !sig.signed.has(name) && (headers[name] || []).length > 0));
            if (missing.length > 0) {
              warnings.push({
                type: "unsigned_headers",
                domain: sig.domain,
                // 同一ドメインに複数の署名がある場合に、どの署名についての警告か示すため保持する
                selector: sig.selector,
                value: missing.map(name => SIGNED_HEADER_LABELS[name]).join(", ")
              });
            }
          }
          if (allCovered) coveredPassCount++;
        }

        // アラインした pass 署名が評価でき、そのいずれも Subject を覆っていない場合に
        // 「受信者が目にする件名をドメイン所有者が保証していない」とみなす
        return {
          warnings,
          subjectUncovered: alignedPassCount > 0 && coveredPassCount === 0
        };
      };
      const dkimCoverage = evaluateSignedHeaderCoverage();

      // ■ 認証強度の弱さ検出
      // 認証が pass していても、送信側の努力で解決できる設定上の弱さがあれば
      // 警告対象とする（設計思想: グリーン＝何もしなくて安全）。
      // ただしバッジ判定には影響させず、各カード内の警告表示のみに使う
      // （DMARC p=none の赤色表示と同じ位置づけ）。
      const detectStrengthWarnings = () => {
        const dkimWarnings = [];
        const dmarcWarnings = [];

        // --- DKIM-Signature ヘッダの署名タグ検査 ---
        // a=rsa-sha1: 衝突攻撃が現実的な非推奨アルゴリズム（RFC 8301 で禁止）
        // l= タグ:    本文の先頭 N バイトのみ署名するため、署名検証を保ったまま
        //             本文末尾へのコンテンツ追記を許してしまう既知の弱点
        const dkimSigHeaders = headers["dkim-signature"] || [];
        const seenWeakAlgo = new Set();
        const seenLimitedScope = new Set();
        for (const sigHeader of dkimSigHeaders) {
          // タグは parseSigTags で読む（"=" の直後で折り返した a= / l= でも警告を取りこぼさない）
          const tags = parseSigTags(sigHeader);
          const sigDomain = tags.d || "";

          if ((tags.a || "").toLowerCase() === "rsa-sha1" && !seenWeakAlgo.has(sigDomain)) {
            seenWeakAlgo.add(sigDomain);
            dkimWarnings.push({ type: "weak_algorithm", domain: sigDomain, value: "rsa-sha1" });
          }

          if (/^\d+$/.test(tags.l || "") && !seenLimitedScope.has(sigDomain)) {
            seenLimitedScope.add(sigDomain);
            dkimWarnings.push({ type: "limited_scope", domain: sigDomain, value: `l=${tags.l}` });
          }
        }

        // --- 署名対象ヘッダの不足（h= タグ） ---
        // 評価は evaluateSignedHeaderCoverage() で済ませてあり、ここでは警告一覧に合流させる
        for (const w of dkimCoverage.warnings) dkimWarnings.push(w);

        // --- DKIM 鍵長検査 ---
        // 鍵長は DKIM-Signature には現れないが、受信側 MTA が
        // Authentication-Results のコメントに "(1024-bit key; ...)" の形で
        // 記録することがある（Gmail 等）。記録がある場合のみ判定する。
        // 注意: Ed25519 署名（RFC 8463）は 256 ビットでも安全なため、
        // 512 ビット未満の表記や ed25519 の言及がある場合は RSA とみなさず警告しない
        const seenWeakKey = new Set();
        for (const sig of dkimResult.results) {
          const segment = sig.segment || "";
          if (/ed25519/i.test(segment)) continue;
          const bitsMatch = segment.match(/(\d{3,5})-bit/i);
          if (bitsMatch) {
            const bits = parseInt(bitsMatch[1], 10);
            if (bits >= 512 && bits < 2048 && !seenWeakKey.has(sig.domain)) {
              seenWeakKey.add(sig.domain);
              dkimWarnings.push({ type: "weak_key", domain: sig.domain, value: `${bits}-bit` });
            }
          }
        }

        // --- DMARC ポリシーパラメータ検査 ---
        // sp= / pct= は DNS 由来の値だが、受信側 MTA が A-R のコメントに
        // "(p=REJECT sp=NONE dis=NONE)" の形で記録した場合のみ判定可能。
        const dmarcSegment = dmarcDetail.rawSegment || "";
        // sp=none: 本ドメインのポリシーが強くてもサブドメインが無防備になる穴。
        // p=none の場合は既存のポリシー赤色表示が同じ問題を示すため重複警告しない
        const spMatch = dmarcSegment.match(/\bsp=([a-zA-Z]+)/i);
        if (spMatch && spMatch[1].toLowerCase() === "none" && dmarcDetail.policy && dmarcDetail.policy !== "none") {
          dmarcWarnings.push({ type: "weak_sp", value: "sp=none" });
        }
        // pct<100: ポリシーが一部のメールにしか適用されない部分施行状態
        const pctMatch = dmarcSegment.match(/\bpct=(\d+)/i);
        if (pctMatch && parseInt(pctMatch[1], 10) < 100) {
          dmarcWarnings.push({ type: "limited_pct", value: `pct=${pctMatch[1]}` });
        }

        return { dkim: dkimWarnings, dmarc: dmarcWarnings };
      };
      const strength = detectStrengthWarnings();

      // ■ 信頼できないソースからの報告値（判定には一切用いない・断り書き表示用）
      // ある方式の信頼済み判定が none のとき、次の「信頼しないソース」に結果が
      // あれば、それを「受信サーバの報告値（未検証）」として控えめに surface する。
      //   ① authserv-id 不一致で除外した標準 Authentication-Results
      //   ② ARC-Authentication-Results（暗号検証不能・偽造可能なため判定外）
      // 設計思想（グリーン昇格は保守的に）を守るため、これらはバッジ・カード判定に
      // 影響させず、ヘッダのピル＋ツールチップで情報提供するに留める。
      const buildReportedUnverified = () => {
        const result = { spf: null, dkim: null, dmarc: null, fromUnmatchedAR: false, fromArc: false, any: false };
        // authserv-id 不一致で信頼対象から外れた標準 A-R
        const untrustedRegular = regularAuth.filter(h => !trustedRegular.includes(h));
        const arcAuthHeaders = headers["arc-authentication-results"] || [];
        const trustedStatus = { spf: spfStatus, dkim: dkimResult.aggregated, dmarc: dmarcStatus };
        for (const type of ["spf", "dkim", "dmarc"]) {
          // 信頼済み判定で結果が出ている方式は報告不要（重複・矛盾の糊塗を避ける）
          if (trustedStatus[type] && trustedStatus[type] !== "none") continue;
          // ①不一致だった標準 A-R を優先、無ければ②ARC-AR
          let status = statusFromHeaderList(untrustedRegular, type);
          let viaAR = status !== "none";
          if (!viaAR) status = statusFromHeaderList(arcAuthHeaders, type);
          if (status === "none") continue;
          result[type] = status;
          if (viaAR) result.fromUnmatchedAR = true; else result.fromArc = true;
          result.any = true;
        }
        return result;
      };
      const reportedUnverified = buildReportedUnverified();

      // ■ 転送サービスが記録した元メールの認証結果（RELAY_ORIGINAL_AUTH_HEADERS）
      // 外側の認証とは別に、転送サービスが元メール受信時に検証した結果を抽出する。
      // 元送信者の DMARC は、全インスタンスが pass の場合のみ pass とみなす
      // （同名ヘッダが複数ある場合に、都合のよい1本だけを採用しないため）。
      const parseRelayOriginalAuth = () => {
        for (const name of RELAY_ORIGINAL_AUTH_HEADERS) {
          const list = headers[name] || [];
          if (list.length === 0) continue;
          const fromMatch = list[0].match(/header\.from\s*=\s*([^;\s()]+)/i);
          return {
            present: true,
            header: name,
            spf: statusFromHeaderList([list[0]], "spf"),
            dkim: statusFromHeaderList([list[0]], "dkim"),
            dmarc: statusFromHeaderList([list[0]], "dmarc"),
            fromDomain: fromMatch ? fromMatch[1].replace(/["']/g, '').toLowerCase() : "",
            dmarcPass: list.every(h => statusFromHeaderList([h], "dmarc") === "pass")
          };
        }
        return { present: false };
      };
      const relayOriginal = parseRelayOriginalAuth();

      // ■ 受信サーバが検証結果を記録していない DKIM 署名
      // 信頼済み A-R に DKIM の結果が無いのに DKIM-Signature ヘッダがある場合、
      // 「署名なし」ではなく「署名はあるが受信サーバが検証していない」状態として区別して示す。
      // 検証結果を Authentication-Results に書かず、SpamAssassin の X-Spam-Status 等にだけ
      // 記録する受信サーバで生じる。X-Spam-* は送信者が自由に付与でき、付与した MTA も
      // 特定できないため、認証結果の代わりには用いない。
      // DKIM-Signature ヘッダ自体も送信者が偽造できるため、署名の存在は安全の根拠にならない。
      // 判定（DKIM: none）は変えず、DKIM カードの表示を補う情報としてのみ使う。
      const collectUnverifiedSignatures = () => {
        if (dkimResult.aggregated !== "none") return [];
        const list = [];
        const seen = new Set();
        for (const sigHeader of (headers["dkim-signature"] || [])) {
          const tags = parseSigTags(sigHeader);
          const domain = tags.d || "";
          const selector = tags.s || "";
          const key = `${domain.toLowerCase()}|${selector.toLowerCase()}`;
          if (seen.has(key)) continue;
          seen.add(key);
          list.push({ domain, selector });
        }
        return list;
      };
      const unverifiedSignatures = collectUnverifiedSignatures();

      return {
        // 信頼した A-R の authserv-id（Microsoft 365 の旧書式の場合は補った EOP ホスト名）
        // 後ろに付く版番号（"mx.microsoft.com 1" の "1"）は authserv-id の一部ではないため表示しない
        authServId: authHeaders.length > 0
          ? splitOnTopLevelSemicolons(authHeaders[0])[0].trim().replace(/\s+\d+$/, "")
          : lastReceivedBy,
        spf: { status: spfStatus, detail: spfDetail },
        // unverifiedSignatures: 受信サーバが検証結果を記録していない署名の {domain, selector}（表示専用）
        dkim: { status: dkimResult.aggregated, detail: dkimDetail, signatures: dkimResult.results, unverifiedSignatures },
        dmarc: { status: dmarcStatus, detail: dmarcDetail },
        alignment,
        strength,
        // アラインした pass 署名が Subject を署名対象に含んでいないか
        // （DKIM リプレイで件名を差し替えうる状態か）
        dkimSubjectUnsigned: dkimCoverage.subjectUncovered,
        reportedUnverified,
        // Microsoft 365 組織内で完結した配送か（注記表示用。判定には影響させない）
        // 外部から EOP を経由したメールには必ず SPF 等の検証結果を記した A-R が付与されるため、
        // 結果を記した A-R が1本でも存在する場合は組織内配送とはみなさない（外部メールへの誤った注記を防ぐ）。
        // 組織内の配送でも Exchange Online は検証を行わなかったことを示す A-R
        //   Authentication-Results: mx.microsoft.com 1; dkim=none (message not signed) header.d=none;dmarc=none ...
        // を付けるため、Microsoft 365 の書式で SPF・DKIM・DMARC のいずれにも none 以外の結果が無い A-R だけなら許す。
        m365Internal: !!providerRoute.rule && providerRoute.rule.detectInternal &&
                      providerRoute.internalOnly &&
                      regularAuth.every(h => isProviderAR(providerRoute.rule, h) &&
                        !splitOnTopLevelSemicolons(h).some(seg => ["spf", "dkim", "dmarc"].some(method => {
                          const result = methodResultOf(seg, method);
                          return result !== null && result !== "none";
                        }))),
        relayOriginal
      };
    };

    // =========================================================
    // 3. parseRoute - 送達経路 (Receivedヘッダ) の解析
    // =========================================================
    const parseRoute = (headers) => {
      // Receivedヘッダは「新しい順(受信側→送信元)」で記録されるため、
      // reverse()を用いて「時系列順(送信元→受信側)」に並び替えて処理する
      const rawReceived = headers["received"] || [];

      // ■ ホップごとの TLS / 暗号化状態の抽出
      // Received ヘッダの記載は受信側 MTA が書くため改ざんは可能だが、
      // 送達経路自体と同じ信頼レベルの参考情報として可視化する。
      // 対応フォーマット例:
      //   Gmail / Microsoft: "(version=TLS1_3 cipher=TLS_AES_128_GCM_SHA256 ...)"
      //   Postfix:           "(using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384 ...)"
      //   プロトコル名:       "with ESMTPS" / "with ESMTPSA"（TLSあり）、
      //                      "with SMTP" / "with ESMTP"（TLSの記録なし）
      const parseTlsInfo = (line) => {
        // バージョン表記の正規化: "TLS1_3" / "TLSv1.3" / "TLS 1.3" → "TLS 1.3"
        const normalizeVersion = (v) => {
          const m = v.match(/(\d+)[._](\d+)/);
          return m ? `TLS ${m[1]}.${m[2]}` : `TLS ${v}`;
        };

        let version = "";
        const versionMatch = line.match(/\bversion=TLS[v_ ]?([\d._]+)/i) ||
                             line.match(/\busing\s+TLSv?([\d.]+)/i) ||
                             line.match(/\bTLSv?(1[._][0-3])\b/);
        if (versionMatch) version = normalizeVersion(versionMatch[1]);

        let cipher = "";
        const cipherMatch = line.match(/\bcipher[= ]([A-Za-z0-9_-]+)/i);
        if (cipherMatch) cipher = cipherMatch[1];

        // with 句のプロトコル名から暗号化有無を推定
        const withMatch = line.match(/\bwith\s+([A-Za-z]+)/);
        const proto = withMatch ? withMatch[1].toUpperCase() : "";
        const tlsProto = /^(ESMTPS|ESMTPSA|SMTPS|UTF8SMTPS|UTF8SMTPSA)$/.test(proto);
        const plainProto = /^(SMTP|ESMTP|ESMTPA|UTF8SMTP|UTF8SMTPA)$/.test(proto);

        // encrypted: true=TLS記録あり / false=平文プロトコル表記でTLS記録なし /
        //            null=判定材料なし（内部配送・with句なし等）
        let encrypted = null;
        if (version || tlsProto) encrypted = true;
        else if (plainProto) encrypted = false;

        return { encrypted, version, cipher };
      };

      return rawReceived.slice().reverse().map(line => {
        const fromMatch = line.match(/\bfrom\s+(.+?)(?=\s+by\s+|;|$)/i);
        // 受信ホスト名の直後に空白なしで続くコメント "host(...)" は表示に含めない
        const byMatch = line.match(/\bby\s+([^\s;()]+)/i);
        const date = parseReceivedDate(line);

        // from 句からIPアドレスを抽出し、内部/外部ネットワークを判定
        const fromClause = fromMatch ? fromMatch[1] : "";
        const ip = extractIPFromReceived(fromClause);
        const isInternal = isPrivateIP(ip);

        return {
          from: fromMatch ? fromMatch[1].trim() : null,
          by: byMatch ? byMatch[1] : null,
          date: date,
          ip: ip,
          isInternal: isInternal,
          tls: parseTlsInfo(line),
          raw: line
        };
      }).filter(hop => hop.from || hop.by);
    };

    // =========================================================
    // 4. parseArcChain - ARC (Authenticated Received Chain) の解析
    // =========================================================
    // メールが転送される際に付与される ARC ヘッダセットを解析し、
    // チェーン番号ごとの検証状態・署名ドメイン・認証サマリーを抽出する。
    // ARC は転送先のMTAがオリジナルの認証結果を保証するための仕組み (RFC 8617)。
    const parseArcChain = (headers) => {
      const arcSeals = headers["arc-seal"] || [];
      const arcAuthResults = headers["arc-authentication-results"] || [];

      if (arcSeals.length === 0 && arcAuthResults.length === 0) return [];

      // ARC-Seal から各チェーンの情報を抽出
      const chains = new Map();
      for (const seal of arcSeals) {
        // ARC-Seal は DKIM-Signature と同じタグリスト形式のため parseSigTags で読む
        // （"=" の前後の空白・折り返しを許し、b= の値の途中への誤マッチも避ける）
        const tags = parseSigTags(seal);
        // チェーン番号 (i=1, i=2, ...)
        const iMatch = (tags.i || "").match(/^(\d+)$/);
        // チェーン検証状態 (cv=none / cv=pass / cv=fail)
        const cvMatch = (tags.cv || "").match(/^(\w+)$/);
        // 署名ドメイン (d=example.com)
        const domain = tags.d || "";

        if (iMatch) {
          const chainNum = parseInt(iMatch[1], 10);
          chains.set(chainNum, {
            i: chainNum,
            cv: cvMatch ? cvMatch[1].toLowerCase() : "unknown",
            domain: domain,
            authSummary: ""
          });
        }
      }

      // ARC-Authentication-Results から各チェーンの認証サマリーを抽出
      // 中身は Authentication-Results と同じ文法（RFC 8601）で、"=" の前後に CFWS を置けるため空白を許す
      for (const aar of arcAuthResults) {
        const iMatch = aar.match(/\bi\s*=\s*(\d+)/);
        if (!iMatch) continue;
        const chainNum = parseInt(iMatch[1], 10);

        // SPF/DKIM/DMARC の結果をコンパクトにまとめる
        // 各方式の結果は区切りの先頭の方式名で読む（"arc=pass (i=1 spf=pass ...)" のような
        // コメント内の、前段の ARC の転記内容を拾わないため。methodResultOf 参照）
        const summaryParts = [];
        const segments = splitOnTopLevelSemicolons(aar);
        for (const method of ["spf", "dkim", "dmarc"]) {
          const result = segments.map(s => methodResultOf(s, method)).find(Boolean);
          if (result) summaryParts.push(`${method}=${result}`);
        }

        if (chains.has(chainNum)) {
          chains.get(chainNum).authSummary = summaryParts.join(" ");
        } else {
          // ARC-Seal がなくても ARC-Authentication-Results だけある場合
          chains.set(chainNum, {
            i: chainNum,
            cv: "unknown",
            domain: "",
            authSummary: summaryParts.join(" ")
          });
        }
      }

      // チェーン番号順にソートして返す
      return Array.from(chains.values()).sort((a, b) => a.i - b.i);
    };

    // =========================================================
    // 5. parseMessageBody - MIME構造を走査してHTML本文を取得
    // =========================================================
    // fullMessage.parts のツリーを再帰的に走査し、text/html パーツを優先的に取得する。
    // HTML が見つからない場合は text/plain にフォールバックする。
    const parseMessageBody = (fullMsg) => {
      let htmlBody = "";
      let textBody = "";

      const walkParts = (parts) => {
        if (!parts) return;
        for (const part of parts) {
          const ct = (part.contentType || "").toLowerCase();
          if (ct === "text/html" && part.body && !htmlBody) {
            htmlBody = part.body;
          } else if (ct === "text/plain" && part.body && !textBody) {
            textBody = part.body;
          }
          // multipart/* の子パーツを再帰走査
          if (part.parts) walkParts(part.parts);
        }
      };

      walkParts(fullMsg.parts);
      return htmlBody || textBody || "";
    };

    // =========================================================
    // 6. analyzeLinkSafety - メール本文のリンク安全性分析
    // =========================================================
    // メール本文のHTML/テキストを解析し、フィッシングの特徴や未信頼ドメイン、
    // プライバシー上の注意点を検出する。
    // findings の level は深刻度と解決手段で4段階に分類される:
    //   [critical]  リンクテキスト偽装、javascript:/data: URI、HTMLフォーム埋め込み
    //               → 明確なフィッシングの兆候。ホワイトリスト対象外。
    //   [suspicious] IPアドレスリンク、IDNホモグラフ、URLショートナー、
    //               送信者と別ドメインを指す QR コード
    //               → リンク先そのものが怪しい書式。ホワイトリスト対象外。
    //   [untrusted]  全リンク外部ドメイン、最大CTAが外部ドメイン
    //               → ドメインが未知なだけ。信頼リスト追加で解消する。
    //   [privacy]    トラッキングピクセル
    //               → プライバシー上の注意喚起。フィッシングではない。
    //   [info]       リンクドメイン一覧、リソースドメイン一覧、QR コードの内容一覧
    // qrCodes: 本文に埋め込まれた画像から background が読み取った QR コードの内容（文字列の配列）
    const analyzeLinkSafety = (bodyContent, headerOrgDomain, trustedDomains, qrCodes) => {
      const findings = [];   // { level: "critical"|"suspicious"|"untrusted"|"privacy"|"info", type, detail }
      const linkDomains = new Map(); // domain → { count, matchesFrom }
      const resourceDomains = new Map(); // domain → { count, matchesFrom } (画像等の外部リソース)
      const qrDomains = new Map(); // QR コードが指す URL の組織ドメイン → { count, matchesFrom }
      let qrNonUrlCount = 0;       // URL 以外の内容（予約番号・チケットコード等）の QR コード数
      const deceptiveDomains = new Set(); // リンクテキスト偽装の実際のリンク先組織ドメイン
      // untrusted レベルの findings から参照される、未信頼かつ Header From と不一致の外部リンクドメイン集合
      // findings 行からワンクリック信頼を行う際の対象ドメイン解決に使用する
      const externalLinkDomains = new Set();

      // フィッシングで多用される URL ショートナーサービスのドメインリスト
      const URL_SHORTENERS = [
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
        "buff.ly", "adf.ly", "bl.ink", "rb.gy", "cutt.ly", "shorturl.at",
        "tiny.cc", "lnkd.in", "surl.li", "rebrand.ly", "v.gd", "qr.ae",
        "bc.vc", "yourls.org"
      ];

      // 本文が無くても画像添付の QR コードは解析対象になるため、どちらも無い場合だけ打ち切る
      if (!bodyContent && !(qrCodes && qrCodes.length > 0)) {
        return { findings, linkDomains, resourceDomains, deceptiveDomains, trackingPixelDomains: new Set(), externalLinkDomains, qrDomains, qrNonUrlCount };
      }

      // DOMParser で本文HTMLをパースし、リンク・フォーム・画像を解析する
      const parser = new DOMParser();
      const doc = parser.parseFromString(bodyContent, "text/html");
      const getOrgDomain = window.getOrganizationalDomain || ((d) => d);

      // ■ ホモグラフ検査の参照ドメイン: 送信者ドメインと信頼済みドメイン（いずれも組織ドメイン）
      // リンク先がこれらに「似せた別ドメイン」（骨格が一致するが実体は異なる）であれば、
      // 正規の送信者が使うことはまず無い偽装リンクとして critical 扱いにする。
      const lookalikeIndex = buildSkeletonIndex([
        headerOrgDomain,
        ...Array.from(trustedDomains || []).map(d => getOrgDomain(domainToAscii(d)))
      ]);
      const lookalikeLinks = new Set();   // "偽装ドメイン ≈ 本物" の表示用文字列
      // 国際化ドメインのリンク先を表示用の "Unicode (ASCII)" 形式で記録する
      const idnLabel = (info) => `${info.unicode} (${info.ascii})`;
      // リンク先ホストのホモグラフ検査（<a> と本文中の URL の両方で使う）
      //   - 紛らわしい文字を含む国際化ドメイン → idnHomographLinks（suspicious）
      //   - 紛らわしい兆候の無い国際化ドメイン → idnLinks（suspicious。表示で区別する）
      //   - 参照ドメインに似せた別ドメイン     → lookalikeLinks（critical）
      const inspectHostHomograph = (host, orgDomain) => {
        const info = analyzeDomainHomograph(host);
        if (info.isIdn) {
          if (info.isDeceptive) idnHomographLinks.add(idnLabel(info));
          else idnLinks.add(idnLabel(info));
        }
        const target = (trustedDomains && trustedDomains.has(orgDomain)) ? null : findLookalikeTarget(orgDomain, lookalikeIndex);
        if (target) {
          lookalikeLinks.add(`${domainToUnicode(orgDomain)} ≈ ${target}`);
          deceptiveDomains.add(orgDomain);
        }
      };

      // ■ フォーム検知 (項目3): メール内の <form> 要素は極めて異常
      const forms = doc.querySelectorAll("form");
      if (forms.length > 0) {
        findings.push({
          level: "critical",
          type: "embedded_form",
          detail: msg("linkEmbeddedForm")
        });
      }

      // ■ リンク解析: 全 <a href="..."> を走査
      // 各リンクの推定表示面積も記録し、最大CTAの判定に使う
      const anchors = doc.querySelectorAll("a[href]");
      const linkInfos = []; // { orgDomain, matchesFrom, estimatedArea }

      // 重複の集約用: 同じ type のドメイン/IPを集めてから1つの finding にまとめる
      // これにより同種の警告が大量に並ぶ肥大化を防ぐ
      const ipAddressLinks = new Set();
      const idnHomographLinks = new Set();
      const idnLinks = new Set();
      const urlShortenerLinks = new Set();

      for (const a of anchors) {
        const href = (a.getAttribute("href") || "").trim();
        if (!href || href.startsWith("#") || href.startsWith("mailto:")) continue;

        // --- 項目2: javascript: / data: URI 検知 ---
        const hrefLower = href.toLowerCase().replace(/\s/g, '');
        if (hrefLower.startsWith("javascript:") || hrefLower.startsWith("data:")) {
          findings.push({
            level: "critical",
            type: "dangerous_scheme",
            detail: msg("linkDangerousScheme") + ` (${escapeHTML(href.substring(0, 30))}...)`
          });
          continue;
        }

        // URL からホスト名を抽出
        let linkHost = "";
        try {
          const url = new URL(href, "http://dummy.invalid");
          linkHost = url.hostname.toLowerCase();
        } catch {
          continue;
        }

        if (!linkHost || linkHost === "dummy.invalid") continue;

        // --- 項目1: リンクテキスト偽装検知 ---
        const linkText = (a.textContent || "").trim();
        const urlInText = linkText.match(/^https?:\/\/([^\/\s?#]+)/i);
        if (urlInText) {
          // 表示テキストのホスト名も、実リンク先（URL パーサが ASCII 表記に変換済み）と同じく
          // ASCII 表記にそろえてから比べる。そろえないと、テキストもリンク先も同じ正規の
          // 国際化ドメイン（例: https://例え.jp/）が、表記の違いだけで偽装と誤判定される。
          const displayHost = domainToAscii(urlInText[1].replace(/:\d+$/, ""));
          const displayOrgDomain = getOrgDomain(displayHost);
          const hrefOrgDomain = getOrgDomain(linkHost);
          if (displayOrgDomain !== hrefOrgDomain) {
            // リンクテキスト偽装（critical）は信頼リスト対象外
            // ドメイン信頼性とは無関係に、表示テキストと実リンク先が異なる場合は必ず警告
            findings.push({
              level: "critical",
              type: "deceptive_text",
              detail: msg("linkDeceptiveText"),
              targetDomain: hrefOrgDomain
            });
            deceptiveDomains.add(hrefOrgDomain);
          }
        }

        // --- 項目4: IPアドレス直指定リンク検知 ---
        // 同一ホストの重複は集約する
        if (isIPv4Like(linkHost) || isIPv6Like(linkHost) || linkHost.startsWith("[")) {
          ipAddressLinks.add(linkHost);
        }

        // --- 項目5: IDNホモグラフ攻撃検知・類似ドメイン検知 ---
        const linkOrgDomain = getOrgDomain(linkHost);
        inspectHostHomograph(linkHost, linkOrgDomain);

        // --- 項目6: URLショートナー検知 ---
        if (URL_SHORTENERS.some(s => linkHost === s || linkHost.endsWith("." + s))) {
          urlShortenerLinks.add(linkHost);
        }

        // --- 項目7: リンクドメイン一覧収集 ---
        const matchesFrom = (linkOrgDomain === headerOrgDomain);
        if (linkDomains.has(linkOrgDomain)) {
          linkDomains.get(linkOrgDomain).count++;
        } else {
          linkDomains.set(linkOrgDomain, { count: 1, matchesFrom });
        }

        // --- CTA推定面積の計算 ---
        // <a> 内に <img> がある場合はその画像サイズ、なければテキスト長で推定
        let estimatedArea = linkText.length * 16; // テキストリンクのデフォルト推定
        const innerImg = a.querySelector("img");
        if (innerImg) {
          const w = parseInt(innerImg.getAttribute("width")) || 0;
          const h = parseInt(innerImg.getAttribute("height")) || 0;
          if (w > 0 && h > 0) estimatedArea = w * h;
          else estimatedArea = 10000; // サイズ不明の画像リンクは大きめに推定
        }
        // ボタン風スタイルの検出: padding や display:block があれば面積を加算
        const style = a.getAttribute("style") || "";
        if (/padding/i.test(style) || /display\s*:\s*block/i.test(style)) {
          estimatedArea = Math.max(estimatedArea, 5000);
        }

        linkInfos.push({ orgDomain: linkOrgDomain, matchesFrom, estimatedArea });
      }

      // ■ QR コードの解析
      // QR コードは受信者がスマートフォンで読み取るため、PC 側のリンク確認や保護を経ずに
      // リンク先が開かれる。本文にリンクを一切置かず QR 画像だけで送金・入力ページへ誘導する
      // 手口（いわゆるクイッシング）では、<a> の解析だけでは何も検出できない。
      // そこで読み取った URL をリンクと同じ書式検査（IP 直指定・短縮 URL・ホモグラフ）にかけ、
      // 送信者と別の組織ドメインを指すものは suspicious として扱う。
      // リンク先が正規サービス（決済サービスの個人間送金ページ等）であっても、無関係な送信者が
      // それを読み取らせること自体が詐欺の典型であるため、信頼リストでは解消しない。
      // URL 以外の内容（予約番号・チケットのコード等）は判定に影響させず、件数のみ情報提供する。
      const qrExternalDomains = new Set();
      for (const qrText of (qrCodes || [])) {
        const text = String(qrText || "").trim();
        if (!/^https?:\/\//i.test(text)) { qrNonUrlCount++; continue; }
        let qrHost = "";
        try {
          qrHost = new URL(text).hostname.toLowerCase();
        } catch {
          qrNonUrlCount++;
          continue;
        }
        if (!qrHost) { qrNonUrlCount++; continue; }
        const qrOrgDomain = getOrgDomain(qrHost);
        if (isIPv4Like(qrHost) || isIPv6Like(qrHost) || qrHost.startsWith("[")) ipAddressLinks.add(qrHost);
        if (URL_SHORTENERS.some(s => qrHost === s || qrHost.endsWith("." + s))) urlShortenerLinks.add(qrHost);
        inspectHostHomograph(qrHost, qrOrgDomain);
        const matchesFrom = (qrOrgDomain === headerOrgDomain);
        if (qrDomains.has(qrOrgDomain)) {
          qrDomains.get(qrOrgDomain).count++;
        } else {
          qrDomains.set(qrOrgDomain, { count: 1, matchesFrom });
        }
        if (!matchesFrom) qrExternalDomains.add(qrOrgDomain);
      }

      // 重複集約された ip/idn/shortener の findings を生成
      // 同種が複数ある場合は detail 末尾に "(host1, host2, +N more)" 形式で集約表示する
      // 表示上の最大件数は 3 までとし、超過分は "+N more" でまとめる
      const formatAggregated = (set) => {
        const arr = Array.from(set);
        if (arr.length === 0) return "";
        const shown = arr.slice(0, 3).map(escapeHTML).join(", ");
        const extra = arr.length > 3 ? `, +${arr.length - 3} more` : "";
        return `(${shown}${extra})`;
      };
      if (ipAddressLinks.size > 0) {
        findings.push({
          level: "suspicious",
          type: "ip_address_link",
          detail: msg("linkIpAddress") + " " + formatAggregated(ipAddressLinks)
        });
      }
      if (urlShortenerLinks.size > 0) {
        findings.push({
          level: "suspicious",
          type: "url_shortener",
          detail: msg("linkShortener") + " " + formatAggregated(urlShortenerLinks)
        });
      }
      if (qrExternalDomains.size > 0) {
        findings.push({
          level: "suspicious",
          type: "qr_external",
          detail: msg("linkQrExternal") + " " + formatAggregated(qrExternalDomains)
        });
      }

      // ■ テキスト状態のURL検出
      // 本文テキストは、改行（<br>）とブロック要素の境目を区切りとして復元してから取り出す。
      // textContent はそれらを何も挟まずに連結するため、"https://example.com<br>サイト運営" が
      // 1 本の URL "https://example.comサイト運営" に見え、日本語部分がホスト名に入り込んでしまう
      // （国際化ドメインとして suspicious に誤判定される）。解析用に作った文書なので書き換えてよい。
      if (doc.body) {
        const TEXT_BLOCK_SELECTOR = "p, div, li, dt, dd, tr, td, th, h1, h2, h3, h4, h5, h6, " +
          "table, ul, ol, blockquote, pre, section, article, header, footer, center, address, hr";
        for (const br of doc.body.querySelectorAll("br")) br.after("\n");
        for (const block of doc.body.querySelectorAll(TEXT_BLOCK_SELECTOR)) block.append("\n");
      }
      const textContent = doc.body ? doc.body.textContent : "";
      // 和文の約物（、。「」『』【】（）！？：など。全角のハイフンとピリオドは除く）はドメイン名に使えないため、URL の終わりとみなす。
      // （"「https://」ではじまり" や "https://（国研）" のような説明文を URL として読まない）
      const textUrlRegex = /https?:\/\/([^\s"'<>)\]\u3000-\u303F\uFF01-\uFF0C\uFF0F\uFF1A-\uFF20\uFF3B-\uFF40\uFF5B-\uFF65]+)/gi;
      // URL の直後に空白なしで日本語が続く場合（"apple.comにアクセス"、"co.jp」で" 等）の終端判定。
      // 実在のトップレベルドメインは、すべて ASCII か、すべて国際化文字かのどちらかで、両者が混ざることはない。
      // そこでホスト名の最後のラベルが英数字で始まり途中から非 ASCII 文字に変わる場合は、その変わり目で打ち切る。
      // （"https://例え.jp/" のような本物の国際化ドメインは最後のラベルが ASCII のままなので影響しない）
      const trimTextUrl = (candidate) => {
        const m = candidate.match(/^(https?:\/\/)([^\/?#]*)/i);
        if (!m) return candidate;
        const hostPart = m[2];
        const lastDot = hostPart.lastIndexOf(".");
        const cut = hostPart.slice(lastDot + 1).match(/^[A-Za-z0-9-]+(?=[^\x00-\x7F])/);
        return cut ? m[1] + hostPart.slice(0, lastDot + 1) + cut[0] : candidate;
      };
      const textUrls = []; // テキスト中のURL一覧（唯一のURL判定に使用）
      let textUrlMatch;
      while ((textUrlMatch = textUrlRegex.exec(textContent)) !== null) {
        try {
          const url = new URL(trimTextUrl(textUrlMatch[0]));
          const host = url.hostname.toLowerCase();
          if (!host) continue;
          const orgDomain = getOrgDomain(host);
          const matchesFrom = (orgDomain === headerOrgDomain);
          textUrls.push({ orgDomain, matchesFrom });
          if (!linkDomains.has(orgDomain)) {
            linkDomains.set(orgDomain, { count: 1, matchesFrom });
          }
          // 本文中の URL もクリックされ得るため、リンクと同じくホモグラフを検査する
          inspectHostHomograph(host, orgDomain);
        } catch {
          // パース不能なURLはスキップ
        }
      }

      // ■ ホモグラフ関連の findings（<a> と本文中の URL の検査結果をまとめて生成）
      // 参照ドメインに似せた別ドメインは、リンクテキスト偽装と同じく信頼リスト対象外の critical。
      if (lookalikeLinks.size > 0) {
        findings.push({
          level: "critical",
          type: "lookalike_domain",
          detail: msg("linkLookalikeDomain") + " " + formatAggregated(lookalikeLinks)
        });
      }
      // 紛らわしい文字を含む国際化ドメインと、兆候の無い国際化ドメインは、いずれも suspicious。
      // 後者は「国際化ドメインであること」自体を知らせるもので、文言で前者と区別する。
      if (idnHomographLinks.size > 0) {
        findings.push({
          level: "suspicious",
          type: "idn_homograph",
          detail: msg("linkIdnHomograph") + " " + formatAggregated(idnHomographLinks)
        });
      }
      if (idnLinks.size > 0) {
        findings.push({
          level: "suspicious",
          type: "idn_domain",
          detail: msg("linkIdnDomain") + " " + formatAggregated(idnLinks)
        });
      }

      // ■ すべてのリンクが外部ドメイン → 未信頼レベル
      // HTMLメール: 全 <a> リンクのドメインがHeader Fromと無関係（信頼済みドメインは除外）
      // テキストメール: 全URLのドメインがHeader Fromと無関係（信頼済みドメインは除外）
      // untrusted レベルはユーザーが信頼リストに追加すれば解消するため、
      // 攻撃の兆候を示す "suspicious" とは区別して扱う。
      const isHtml = /<[a-z][\s\S]*>/i.test(bodyContent);
      const isSafeLink = (l) => l.matchesFrom || (trustedDomains && trustedDomains.has(l.orgDomain));
      let hasAllExternalWarning = false;
      if (isHtml && linkInfos.length > 0 && !linkInfos.some(isSafeLink)) {
        findings.push({ level: "untrusted", type: "all_links_external", detail: msg("linkAllExternalUntrusted") });
        hasAllExternalWarning = true;
        // 対象の外部ドメインを externalLinkDomains に収集
        for (const l of linkInfos) {
          if (!l.matchesFrom && !(trustedDomains && trustedDomains.has(l.orgDomain))) {
            externalLinkDomains.add(l.orgDomain);
          }
        }
      } else if (!isHtml && textUrls.length > 0 && !textUrls.some(isSafeLink)) {
        findings.push({ level: "untrusted", type: "all_links_external", detail: msg("linkAllExternalUntrusted") });
        hasAllExternalWarning = true;
        for (const l of textUrls) {
          if (!l.matchesFrom && !(trustedDomains && trustedDomains.has(l.orgDomain))) {
            externalLinkDomains.add(l.orgDomain);
          }
        }
      }

      // ■ 最大CTAリンクが外部ドメイン → 未信頼レベル
      // メール内で最も目立つクリック領域（推定面積最大）のリンク先が送信者ドメインと異なる場合
      // 全リンク外部警告が出ている場合は冗長なので省略
      if (!hasAllExternalWarning && linkInfos.length > 0) {
        const largestCta = linkInfos.reduce((max, cur) => cur.estimatedArea > max.estimatedArea ? cur : max);
        if (!isSafeLink(largestCta)) {
          findings.push({ level: "untrusted", type: "cta_external", detail: msg("linkCtaExternalUntrusted") });
          externalLinkDomains.add(largestCta.orgDomain);
        }
      }

      // ■ 画像・外部リソース解析
      const images = doc.querySelectorAll("img[src]");
      let trackingPixelCount = 0;
      const trackingPixelDomains = new Set(); // トラッキングピクセルの配信元ドメイン
      for (const img of images) {
        const src = (img.getAttribute("src") || "").trim();
        if (!src || src.startsWith("data:") || src.startsWith("cid:")) continue;

        let imgHost = "";
        try {
          const url = new URL(src, "http://dummy.invalid");
          imgHost = url.hostname.toLowerCase();
        } catch {
          continue;
        }
        if (!imgHost || imgHost === "dummy.invalid") continue;

        const imgOrgDomain = getOrgDomain(imgHost);
        const matchesFrom = (imgOrgDomain === headerOrgDomain);

        // トラッキングピクセル検知: 1x1 や 0x0 の非表示画像
        const w = parseInt(img.getAttribute("width")) || -1;
        const h = parseInt(img.getAttribute("height")) || -1;
        const style = img.getAttribute("style") || "";
        const isPixel = (w >= 0 && w <= 2 && h >= 0 && h <= 2) ||
                        /width\s*:\s*[01]px/i.test(style) ||
                        /height\s*:\s*[01]px/i.test(style) ||
                        /display\s*:\s*none/i.test(style) ||
                        /visibility\s*:\s*hidden/i.test(style);
        if (isPixel) {
          trackingPixelCount++;
          trackingPixelDomains.add(imgOrgDomain);
        }

        // リソースドメイン一覧に追加（トラッキングピクセルも含める）
        if (resourceDomains.has(imgOrgDomain)) {
          resourceDomains.get(imgOrgDomain).count++;
        } else {
          resourceDomains.set(imgOrgDomain, { count: 1, matchesFrom });
        }
      }

      // トラッキングピクセルが検出された場合は privacy レベルとして情報提供
      // プライバシー上の注意喚起であり、フィッシング指標ではない。グリーン判定は阻害しない。
      if (trackingPixelCount > 0) {
        findings.push({
          level: "privacy",
          type: "tracking_pixel",
          detail: msg("linkTrackingPixel") + ` (×${trackingPixelCount})`
        });
      }

      // findings の重複排除（同じ type + detail は1回だけ）
      const uniqueFindings = [];
      const seenFindings = new Set();
      for (const f of findings) {
        const key = `${f.type}|${f.detail}`;
        if (!seenFindings.has(key)) {
          seenFindings.add(key);
          uniqueFindings.push(f);
        }
      }

      return { findings: uniqueFindings, linkDomains, resourceDomains, deceptiveDomains, trackingPixelDomains, externalLinkDomains, qrDomains, qrNonUrlCount };
    };

    // =========================================================
    // 7. determineSecurityStatus - 総合的なセキュリティ判定
    // =========================================================
    // 認証結果・アライメント・フィッシング指標を総合し、バッジ色と判定理由を決定する。
    // グリーン条件:
    //   SPF pass, DKIM pass, DMARC pass (policy ≠ none),
    //   DMARCアライメント成立, 表示名なりすましなし,
    //   critical/suspicious/untrusted のいずれのリンク指標もなし,
    //   表示の並びを変える上書き（RLO/LRO）による文字列偽装なし
    // エンベロープドメイン不一致: DMARC pass かつアライメント成立時はグリーンを阻害しない
    // senderHomograph:  parseEnvelope が返す送信者ドメインのホモグラフ検査結果
    // replyToHomograph: parseEnvelope が返す Reply-To ドメインのホモグラフ検査結果（該当なしは null）
    // bidiSpoof: { locations: detectBidiOverrideSpoofing が返す、並びを変える上書き（RLO/LRO）の検出箇所,
    //              displayName: 制御文字を含んだままの表示名（偽装箇所の提示用） }
    const determineSecurityStatus = (authResults, isDomainAligned, envelopeFrom, isDisplayNameSpoofed, linkSafety, senderHomograph, replyToHomograph, bidiSpoof) => {
      const isSpfOk = authResults.spf.status === "pass";
      const isDkimOk = authResults.dkim.status === "pass";
      // DMARC は pass のみを合格とする。
      // status=none（DMARCレコード未設定）は管理者がレコードを追加すれば解決できるため、
      // 「設定不備」として警告対象にする。
      const isDmarcOk = authResults.dmarc.status === "pass";

      // ■ DMARCポリシーの情報表示
      // p=none は「DMARCレコードはあるが認証失敗でも何もしない」という設定。
      // DMARCカード内でポリシーを赤色表示して管理者に改善を促すが、
      // 認証自体は成功しているためグリーン判定は阻害しない。
      // （一般ユーザーにはp=noneで自動展開しないことで情報過多を防ぐ）

      // ■ DMARCアライメント判定 (RFC 7489)
      // SPFドメイン(smtp.mailfrom)またはDKIM署名ドメイン(header.d)の
      // 少なくとも一方がHeader Fromの組織ドメインと一致する必要がある。
      // 両方とも不一致の場合、認証が通っていても信頼性が低い。
      const al = authResults.alignment || {};
      const isDmarcAligned = !!(al.spfAligned || al.dkimAligned);

      // ■ リンク系指標の集約 (4レベル)
      // critical:   確度の高いフィッシング指標。専用バッジへ昇格。
      // suspicious: ドメインや書式そのものが怪しいが、ホワイトリスト対象外のため
      //             警告として扱う（グリーン阻害）。
      // untrusted:  未信頼外部ドメインなだけで、信頼リスト追加で解消する。
      //             思想に従いユーザーが信頼表明するまでグリーンにはしない（阻害あり）。
      // privacy:    トラッキングピクセル等のプライバシー注意。グリーン阻害なし。
      const hasCriticalPhishing = linkSafety?.findings?.some(f => f.level === "critical") || false;
      const hasSuspiciousLink = linkSafety?.findings?.some(f => f.level === "suspicious") || false;
      const hasUntrustedLink = linkSafety?.findings?.some(f => f.level === "untrusted") || false;
      // privacy レベル（トラッキングピクセル等）は判定に影響しない

      // ■ 判定理由の収集: グリーンでない全理由を記録
      // 認証系は実ステータスを含め、アライメントはpassかつ不成立の場合のみ記録
      const verdictReasons = [];

      // ■ 総合判定
      // DMARCがpassかつアライメント成立していれば、エンベロープドメイン不一致はグリーンを阻害しない
      // （SendGrid等の正当な外部配信サービス利用パターンに対応）
      const domainCheckOk = isDmarcOk && isDmarcAligned ? true : isDomainAligned;

      // ■ 転送サービス経由メールの元送信者認証
      // 外側の認証が示すのは「転送サービスが自ドメインで送った」ことまでで、
      // 元送信者の正当性は転送サービスが記録した元メールの認証結果にしか現れない。
      // その報告値が存在し DMARC pass でない場合は、外側がすべて pass でもグリーンにしない。
      // 報告値は検証不能なため、ヘッダが無いメールの判定を緩める方向には使わない。
      const relayOriginal = authResults.relayOriginal || { present: false };
      const isRelayOriginalUnverified = relayOriginal.present && !relayOriginal.dmarcPass;

      // ■ 送信者ドメインのホモグラフ（見た目の偽装）
      // 偽ドメインを取得した攻撃者は認証を正しく通せるため、認証結果とは独立に判定する。
      // 「別のドメインになりすますための文字が使われている」こと自体が確度の高い攻撃の兆候であり、
      // リンク偽装と同じくフィッシング判定（最も重いバッジ）に昇格させる。
      const isSenderHomograph = !!(senderHomograph && senderHomograph.isHomograph);

      // ■ Reply-To ドメインのホモグラフ
      // 返信先が偽装ドメインなら、返信を攻撃者へ誘導する手口の可能性が高い。
      // 送信者ドメイン自体は正当でありうるためフィッシング判定までは上げないが、
      // 受信者が注意すべき事柄が残る以上グリーンにはしない（警告付きの判定に留める）。
      const isReplyToHomograph = !!replyToHomograph;

      // ■ DKIM リプレイの余地（件名が署名で守られていない）
      // DMARC が DKIM アライメントだけで pass している（SPF はアラインしていない）場合、
      // 「正規の送信基盤から直接届いた」保証は無く、ドメイン所有者が保証するのは署名範囲だけになる。
      // その署名が Subject を含まなければ、正規の署名付きメールを入手した第三者が
      // 件名を差し替えて再送しても DMARC pass のまま届く。
      // （Content-Type の未署名は悪用に本文側の前提条件が要り、大手サービスでも一般的なため
      //   判定には用いず、DKIM カード内の警告に留める。evaluateSignedHeaderCoverage 参照）
      // 署名範囲は送信側（署名を行う送信基盤）が広げれば解消できる不備のためグリーンにはしないが、
      // 認証自体は成功しており偽装と断定はできないため、警告付きの判定に留める。
      // SPF もアラインしている場合は第三者による再送が成立しないため、DKIM カード内の警告のみとする。
      const isDkimReplayRisk = isDmarcOk && !!al.dkimAligned && !al.spfAligned &&
                               !!authResults.dkimSubjectUnsigned;

      // ■ 双方向テキストの上書き（RLO/LRO）による文字列偽装
      // 格納された文字の並びと画面上の並びを食い違わせる、偽装そのものを目的とした手口。
      // 自前ドメインで認証を正しく通した迷惑メールが、キーワードフィルタの回避に使う。
      // 正当な文章（右から左に書く言語を含む）では並びを変える上書きは使われないため、
      // リンク偽装と同じくフィッシング判定（最も重いバッジ）に昇格させる。
      const bidiSpoofLocations = (bidiSpoof && bidiSpoof.locations) || [];
      const isBidiSpoofed = bidiSpoofLocations.length > 0;

      const isSecure = isSpfOk && isDkimOk && isDmarcOk &&
                       domainCheckOk && isDmarcAligned &&
                       !isDisplayNameSpoofed && !hasCriticalPhishing &&
                       !hasSuspiciousLink && !hasUntrustedLink &&
                       !isRelayOriginalUnverified && !isSenderHomograph && !isReplyToHomograph &&
                       !isDkimReplayRisk && !isBidiSpoofed;

      // 認証系: pass 以外なら実際のステータスを記録 (例: "SPF: softfail")
      if (!isSpfOk) verdictReasons.push(`SPF: ${authResults.spf.status}`);
      if (!isDkimOk) verdictReasons.push(`DKIM: ${authResults.dkim.status}`);
      if (!isDmarcOk) verdictReasons.push(`DMARC: ${authResults.dmarc.status}`);
      // アライメント: 認証が pass しているのにアライメント不成立の場合のみ表示
      // ただし DMARC pass かつ DMARC アライメント成立（SPF/DKIMの片方が成立）の場合は、
      // もう片方の個別アライメント失敗は DMARC 上問題ないため非表示にする。
      // 例: Sailthru等のバルク配信で d=service.com、SPF が brand.com で aligned のケース。
      const dmarcOverallOk = isDmarcOk && isDmarcAligned;
      if (!dmarcOverallOk && isSpfOk && !al.spfAligned) verdictReasons.push("spf_align_fail");
      if (!dmarcOverallOk && isDkimOk && !al.dkimAligned) verdictReasons.push("dkim_align_fail");
      if (!domainCheckOk) verdictReasons.push("domain_not_aligned");
      if (isDisplayNameSpoofed) verdictReasons.push("display_name_spoofed");
      if (isRelayOriginalUnverified) verdictReasons.push("relay_original_unverified");
      if (isDkimReplayRisk) verdictReasons.push("dkim_replay_risk");
      // 送信者ドメインの偽装は、リンク起因のフィッシングと区別できるよう判定理由として明示する
      if (isSenderHomograph) verdictReasons.push("sender_homograph");
      if (isReplyToHomograph) verdictReasons.push("reply_to_homograph");
      // 文字列偽装は、リンク起因のフィッシングと同時に起きても原因が分かるよう判定理由として明示する
      if (isBidiSpoofed) verdictReasons.push("bidi_override");
      // phishing_critical はバッジ自体が「💀 フィッシング検出」になるため判定理由には含めない
      // privacy（トラッキングピクセル）は判定理由タグに出さず、リンク安全性カード内で情報提供
      if (hasSuspiciousLink) verdictReasons.push("phishing_suspicious");
      if (hasUntrustedLink) verdictReasons.push("link_untrusted");

      let badgeClass = "warning";
      let badgeText = msg("badgeUnverified");

      if (isSenderHomograph) {
        // 送信者ドメインの偽装: リンクの有無に関わらずフィッシング判定。
        // バッジ文言は「リンク先相違」ではなく「なりすましドメイン」とし、原因を取り違えさせない。
        badgeClass = "phishing";
        badgeText = msg("badgeHomograph");
      } else if (hasCriticalPhishing) {
        // フィッシング確定: リンク偽装等の確度が極めて高い指標 → 専用バッジ（レッドより重い）
        badgeClass = "phishing";
        badgeText = msg("badgePhishing");
      } else if (isBidiSpoofed) {
        // 文字列偽装: リンクの有無に関わらずフィッシング判定。
        // バッジ文言は「リンク先相違」ではなく「文字列の偽装」とし、原因を取り違えさせない。
        badgeClass = "phishing";
        badgeText = msg("badgeBidiSpoof");
      } else if (isSecure) {
        badgeClass = "secure";
        badgeText = msg("badgeAuthPass");
      } else if (authResults.dmarc.status === "fail" ||
                 ((authResults.spf.status === "fail" || authResults.dkim.status === "fail") && !(isDmarcOk && isDmarcAligned))) {
        // DMARC が pass しアラインしている場合は、SPF・DKIM の一方の fail だけでは赤にしない。
        // DMARC はどちらか一方がアラインして pass すれば成立する仕組みで、転送（SPF は転送先の IP で
        // 評価されるため fail する）や、経路上での本文の書き換え（署名の一部が fail する）では、
        // 正規のメールでも片方だけが fail する。ドメイン所有者の認証は成立しているため偽装とは言えず、
        // 下の「SPF/DKIM・DMARC が通っているが他の条件で不合格」の警告付き判定に留める
        // （fail した方式は判定理由タグに赤で表示される）。
        badgeClass = "danger";
        badgeText = msg("badgeAuthFailed");
      } else if ((isSpfOk || isDkimOk) && isDmarcOk) {
        // SPF/DKIM・DMARC全て通っているが他の条件（アライメント・なりすまし等）で不合格
        // DMARC が検証するのはヘッダ From であり、エンベロープ送信者が空（Return-Path: <>）や
        // 取得できない場合でも DMARC pass の事実は変わらないため、ここでは envelopeFrom を問わない。
        // （空の送信者は配送エラー通知・自動応答のほか、SPF を HELO で評価させる手口にも使われる）
        badgeClass = "warning";
        badgeText = msg("badgeAuthPassWarning");
      } else if ((isSpfOk || isDkimOk) && envelopeFrom !== "Unknown") {
        // SPF/DKIMの一部は通っているがDMARCがpassでない → 「認証成功」とは言わない
        badgeClass = "warning";
        badgeText = msg("badgeAuthPartial");
      }

      return {
        isSecure,
        isSpfOk,
        isDkimOk,
        isDmarcOk,
        isDmarcAligned,
        hasCriticalPhishing,
        hasSuspiciousLink,
        hasUntrustedLink,
        isSenderHomograph,
        isBidiSpoofed,
        bidiSpoofLocations,
        bidiDisplayName: (bidiSpoof && bidiSpoof.displayName) || "",
        verdictReasons,
        badgeClass,
        badgeText,
        shouldAutoExpand: false
      };
    };

    // =========================================================
    // 8. buildUI - UI構築 (HTML/CSS) — Shadow DOM・i18n・ダークモード完全対応
    // =========================================================
    const buildUI = (envelope, authResults, routeHops, security, arcChain, linkSafety, trustedDomains, compactMode) => {

      // --- スタイル定義 (CSS変数によるダークモード完全対応) ---
      const style = document.createElement('style');
      style.textContent = `
        /* === Shadow DOM ホスト要素のリセット === */
        /* HTMLメールのCSSがアドオンUIに影響しないよう、:host で全スタイルを初期化する */
        :host {
          all: initial;
          display: block;
        }

        /* === CSS カスタムプロパティ (ライトモードデフォルト) === */
        .maiv-container {
          --maiv-bg: #f9f9fa;
          --maiv-border: #ccc;
          --maiv-text: #333;
          --maiv-text-secondary: #555;
          --maiv-text-muted: #666;
          --maiv-text-faint: #999;
          --maiv-text-strong: #222;
          --maiv-text-strongest: #111;
          --maiv-card-bg: white;
          --maiv-card-border: #e0e0e0;
          --maiv-card-title-color: #555;
          --maiv-card-title-border: #eee;
          --maiv-highlight-bg: #f1f3f4;
          --maiv-highlight-border: #ccc;
          --maiv-route-border: #eee;
          --maiv-route-origin-bg: #f0f8ff;
          --maiv-shadow: rgba(0,0,0,0.05);
          --maiv-pass: #2e7d32;
          --maiv-fail: #d32f2f;
          --maiv-none: #757575;
          --maiv-delay-normal: #666;
          --maiv-delay-warning: #e65100;
          --maiv-delay-danger: #d32f2f;
          --maiv-align-ok-text: #2e7d32;
          --maiv-align-warn-bg: #fff3e0;
          --maiv-align-warn-text: #e65100;
          --maiv-align-ng-bg: #ffebee;
          --maiv-align-ng-text: #c62828;
          --maiv-policy-reject-bg: #e3f2fd;
          --maiv-policy-reject-text: #1565c0;
          --maiv-policy-quarantine-bg: #fff3e0;
          --maiv-policy-quarantine-text: #e65100;
          --maiv-policy-none-bg: #ffebee;
          --maiv-policy-none-text: #c62828;
          --maiv-mismatch-color: #e65100;
          --maiv-mailing-list-bg: #e3f2fd;
          --maiv-mailing-list-text: #1565c0;
          /* 未信頼ドメイン（untrusted）: 既存 warn 系を流用 */
          --maiv-untrusted-bg: #fff8e1;
          --maiv-untrusted-text: #b27300;
          /* プライバシー注意（privacy）: 控えめな青灰色系（情報提供ニュアンス） */
          --maiv-privacy-bg: #eceff1;
          --maiv-privacy-text: #455a64;
        }

        /* === ダークモード === */
        @media (prefers-color-scheme: dark) {
          .maiv-container {
            --maiv-bg: #2b2b2b;
            --maiv-border: #555;
            --maiv-text: #e0e0e0;
            --maiv-text-secondary: #ccc;
            --maiv-text-muted: #aaa;
            --maiv-text-faint: #888;
            --maiv-text-strong: #e0e0e0;
            --maiv-text-strongest: #f0f0f0;
            --maiv-card-bg: #3a3a3a;
            --maiv-card-border: #555;
            --maiv-card-title-color: #bbb;
            --maiv-card-title-border: #555;
            --maiv-highlight-bg: #444;
            --maiv-highlight-border: #666;
            --maiv-route-border: #555;
            --maiv-route-origin-bg: #1a2a3a;
            --maiv-shadow: rgba(0,0,0,0.3);
            --maiv-pass: #66bb6a;
            --maiv-fail: #ef5350;
            --maiv-none: #aaa;
            --maiv-delay-normal: #aaa;
            --maiv-delay-warning: #ffb74d;
            --maiv-delay-danger: #ef5350;
            --maiv-align-ok-text: #66bb6a;
            --maiv-align-warn-bg: #4a3000;
            --maiv-align-warn-text: #ffcc80;
            --maiv-align-ng-bg: #4a1c1c;
            --maiv-align-ng-text: #ef9a9a;
            --maiv-policy-reject-bg: #1a2a3a;
            --maiv-policy-reject-text: #64b5f6;
            --maiv-policy-quarantine-bg: #4a3000;
            --maiv-policy-quarantine-text: #ffcc80;
            --maiv-policy-none-bg: #4a1c1c;
            --maiv-policy-none-text: #ef9a9a;
            --maiv-mismatch-color: #ffb74d;
            --maiv-mailing-list-bg: #1a2a3a;
            --maiv-mailing-list-text: #64b5f6;
            /* 未信頼・プライバシーのダークモード対応 */
            --maiv-untrusted-bg: #3a2e00;
            --maiv-untrusted-text: #ffd54f;
            --maiv-privacy-bg: #2a3238;
            --maiv-privacy-text: #b0bec5;
          }
        }

        /* ダークモードでのフィッシングバッジ */
        @media (prefers-color-scheme: dark) {
          .maiv-badge.phishing {
            background-color: #2a0000;
            color: #ff5252;
            border-color: #ff5252;
          }
          @keyframes maiv-phishing-pulse {
            0%, 100% { background-color: #2a0000; color: #ff5252; }
            50% { background-color: #ff5252; color: #1a0000; }
          }
        }

        /* === コンポーネントスタイル (CSS変数使用) === */
        .maiv-container {
          font-family: "Segoe UI", Meiryo, sans-serif;
          background-color: var(--maiv-bg);
          border-bottom: 1px solid var(--maiv-border);
          padding: 10px 12px;
          margin-bottom: 15px;
          color: var(--maiv-text);
          font-size: 13px;
          box-shadow: 0 2px 4px var(--maiv-shadow);
        }

        .maiv-header {
          display: flex; align-items: center;
          cursor: pointer; user-select: none;
          padding: 4px 0; transition: opacity 0.2s;
        }
        .maiv-header:hover { opacity: 0.8; }

        .maiv-badge { font-weight: bold; padding: 6px 10px; border-radius: 4px; margin-right: 8px; color: white; font-size: 14px; letter-spacing: 0.5px; white-space: nowrap; }
        .maiv-badge.secure { background-color: #2e7d32; }
        .maiv-badge.warning { background-color: #ed6c02; }
        .maiv-badge.danger { background-color: #d32f2f; }
        .maiv-badge.phishing {
          background-color: #fff;
          color: #b71c1c;
          border: 2px solid #d32f2f;
          animation: maiv-phishing-pulse 0.8s ease-in-out 5;
        }
        @keyframes maiv-phishing-pulse {
          0%, 100% { background-color: #fff; color: #b71c1c; }
          50% { background-color: #d32f2f; color: #fff; }
        }

        .maiv-header-domain { font-size: 17px; font-weight: bold; color: var(--maiv-text-strong); }
        .maiv-header-mismatch { font-size: 13px; color: var(--maiv-mismatch-color); font-weight: bold; margin-left: 6px; }
        .maiv-mailing-list-tag {
          font-size: 11px; font-weight: bold;
          padding: 2px 8px; border-radius: 10px; margin-left: 8px;
          background-color: var(--maiv-mailing-list-bg);
          color: var(--maiv-mailing-list-text);
        }
        /* 判定理由タグ: 全理由をピルタグで横並び（折り返し可） */
        .maiv-verdict-reasons-wrap {
          display: inline-flex; flex-wrap: wrap; gap: 4px; margin-left: 8px; align-items: center;
        }
        .maiv-verdict-reason {
          font-size: 10px; font-weight: bold;
          padding: 2px 8px; border-radius: 10px;
          white-space: nowrap;
        }
        .maiv-verdict-reason.reason-warning {
          background-color: var(--maiv-align-warn-bg); color: var(--maiv-align-warn-text);
        }
        .maiv-verdict-reason.reason-danger {
          background-color: var(--maiv-align-ng-bg); color: var(--maiv-align-ng-text);
        }
        /* 未信頼リンクの判定理由タグ: 警告より一段控えめな配色 */
        .maiv-verdict-reason.reason-untrusted {
          background-color: var(--maiv-untrusted-bg); color: var(--maiv-untrusted-text);
        }
        /* 信頼できない報告値ピル: 判定に算入しない情報提供。点線下線とヘルプ
           カーソルで「hover で全文の断り書きが出る」ことを示す。控えめな情報色
           （privacy 系）を流用し、警告色と混同させない。 */
        .maiv-reported-pill {
          font-size: 10px; font-weight: bold;
          padding: 2px 8px; border-radius: 10px; margin-left: 8px;
          background-color: var(--maiv-privacy-bg); color: var(--maiv-privacy-text);
          white-space: nowrap; cursor: help;
          text-decoration: underline dotted; text-underline-offset: 2px;
        }

        /* コンパクト表示モード: options 画面で有効化すると .maiv-container に
           付与される。小さい画面でメール本文の縦スペースを圧迫しないよう、
           常時表示される通知バーの縦方向の占有を大きく抑える。バーの高さは
           その中で最も背の高い要素で決まるため、コンテナ余白・ヘッダ余白・
           バッジ・ドメイン名に加えて、同じ行に並ぶコピーボタンも併せて縮める
           （いずれか一つでも大きいままだとバー全体が縮まらない）。配色や判定には
           手を入れず、ダークモードの CSS 変数もそのまま継承するため、表示の意味は
           変わらず高さだけが下がる。 */
        .maiv-container.maiv-compact { padding: 2px 8px; margin-bottom: 4px; }
        .maiv-container.maiv-compact .maiv-header { padding: 0; }
        .maiv-container.maiv-compact .maiv-badge { padding: 2px 6px; font-size: 11px; }
        .maiv-container.maiv-compact .maiv-header-domain { font-size: 12px; }
        .maiv-container.maiv-compact .maiv-copy-btn { padding: 2px 6px; font-size: 10px; }

        .maiv-toggle-icon { margin-left: 15px; margin-right: 15px; color: var(--maiv-text-faint); transition: transform 0.3s; display: inline-block; }
        .maiv-toggle-icon.expanded { transform: rotate(180deg); }

        /* コピーボタン */
        .maiv-copy-btn {
          padding: 4px 8px; font-size: 11px; border-radius: 3px;
          background: transparent; border: 1px solid var(--maiv-text-faint);
          color: var(--maiv-text-secondary); cursor: pointer;
          margin-right: 8px; white-space: nowrap; transition: all 0.2s;
        }
        .maiv-copy-btn:hover {
          background: var(--maiv-highlight-bg); color: var(--maiv-text-strong);
          border-color: var(--maiv-text-secondary);
        }

        .maiv-body-wrapper { max-height: 0; overflow: hidden; transition: max-height 0.3s ease-out; }
        .maiv-body-wrapper.expanded { max-height: 3000px; transition: max-height 0.5s ease-in; }
        .maiv-body-inner { padding-top: 10px; }
        .maiv-body-content { display: flex; flex-direction: column; gap: 10px; }

        /* 上段: アドレス(2) / SPF(1) / DKIM(1) / DMARC(1) */
        .maiv-grid { display: grid; grid-template-columns: 2fr 1fr 1fr 1fr; gap: 10px; }
        /* 下段: 送達経路(2) / ARCチェーン(2) / リンク安全性(1) */
        .maiv-grid-bottom { display: grid; grid-template-columns: 2fr 2fr 1fr; gap: 10px; }
        /* データなしカードの空状態表示 */
        .maiv-empty-state { color: var(--maiv-text-faint); font-size: 11px; font-style: italic; padding: 8px 0; }
        .maiv-card {
          background-color: var(--maiv-card-bg);
          border: 1px solid var(--maiv-card-border);
          border-radius: 6px; padding: 10px;
        }
        .maiv-card-title { font-size: 11px; font-weight: bold; color: var(--maiv-card-title-color); text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 6px; padding-bottom: 4px; border-bottom: 1px solid var(--maiv-card-title-border); }

        /* 折りたたみ可能なカード */
        .maiv-card-title.maiv-collapsible {
          cursor: pointer; user-select: none; display: flex; align-items: center; gap: 4px;
        }
        .maiv-card-title.maiv-collapsible:hover { opacity: 0.7; }
        .maiv-card-title.maiv-collapsible::before {
          content: "▶"; font-size: 8px; transition: transform 0.2s; display: inline-block; flex-shrink: 0;
        }
        .maiv-card-title.maiv-collapsible.maiv-expanded::before {
          transform: rotate(90deg);
        }
        .maiv-collapsible-body {
          max-height: 0; overflow: hidden; transition: max-height 0.3s ease;
        }
        .maiv-collapsible-body.maiv-expanded {
          max-height: 2000px;
        }
        /* 認証カードの最小高さ（折りたたみ時もステータス行を維持） */
        .maiv-auth-card { min-height: 70px; }
        .maiv-status-row { display: flex; align-items: center; gap: 6px; margin-bottom: 2px; }
        .maiv-status-icon { font-size: 16px; }

        .maiv-route-table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 4px; }
        .maiv-route-table td { padding: 4px 6px; border-bottom: 1px solid var(--maiv-route-border); vertical-align: top; }
        .maiv-route-origin { background-color: var(--maiv-route-origin-bg); font-weight: bold; color: var(--maiv-text-strongest); border-left: 3px solid #2196f3; }
        .maiv-route-hop { color: var(--maiv-text-secondary); }
        .maiv-route-by { color: var(--maiv-text-faint); font-size: 0.9em; font-weight: normal; }
        .maiv-route-time { text-align: right; color: var(--maiv-text-faint); white-space: nowrap; }
        .maiv-route-delay { width: 60px; text-align: right; font-weight: bold; font-family: monospace; font-size: 0.9em; }
        .maiv-route-tls { text-align: right; white-space: nowrap; padding-left: 6px; }
        .maiv-delay-none { color: var(--maiv-border); }
        .maiv-delay-origin { color: var(--maiv-text-strongest); }
        .maiv-delay-normal { color: var(--maiv-delay-normal); }
        .maiv-delay-warning { color: var(--maiv-delay-warning); }
        .maiv-delay-danger { color: var(--maiv-delay-danger); }

        .status-pass { color: var(--maiv-pass); font-weight: bold; }
        .status-fail { color: var(--maiv-fail); font-weight: bold; }
        .status-none { color: var(--maiv-none); }

        /* SPF/DKIMカード内のアライメントラベル色分け */
        .maiv-align-pass { color: var(--maiv-pass); }
        .maiv-align-fail { color: var(--maiv-fail); }

        .align-ok { color: var(--maiv-align-ok-text); font-weight: bold; font-size: 11px; margin-top: 6px; }
        .align-ng { background-color: var(--maiv-align-ng-bg); color: var(--maiv-align-ng-text); font-weight: bold; padding: 6px; border-radius: 4px; font-size: 12px; margin-top: 6px; display: block; }
        .align-warn { background-color: var(--maiv-align-warn-bg); color: var(--maiv-align-warn-text); font-weight: bold; padding: 6px; border-radius: 4px; font-size: 12px; margin-top: 6px; display: block; }
        /* 判定に影響しない情報提供の注記（組織内配送・転送元の報告値など）。
           警告色と混同させないよう privacy 系の情報色を流用し、ダークモードも変数で追従する。 */
        .align-info { background-color: var(--maiv-privacy-bg); color: var(--maiv-privacy-text); font-weight: bold; padding: 6px; border-radius: 4px; font-size: 12px; margin-top: 6px; display: block; }

        .address-row { margin-bottom: 4px; display: flex; align-items: center; }
        .address-label { color: var(--maiv-text-muted); width: 85px; display: inline-block; font-size: 10px; text-transform: uppercase; flex-shrink: 0; }
        .address-highlight {
          font-size: 11px; font-weight: bold; color: var(--maiv-text-strongest);
          background-color: var(--maiv-highlight-bg); padding: 3px 6px; border-radius: 3px;
          border: 1px solid var(--maiv-highlight-border); word-break: break-all;
          direction: ltr; unicode-bidi: embed; min-width: 0;
        }

        .maiv-detail-text { font-size: 11px; color: var(--maiv-text-muted); margin-top: 4px; }
        .maiv-expanded-detail { font-size: 10px; color: var(--maiv-text-muted); margin-top: 6px; padding-top: 6px; border-top: 1px dashed var(--maiv-card-title-border); }
        .maiv-prop-row { display: flex; gap: 6px; padding: 1px 0; }
        .maiv-prop-key { color: var(--maiv-text-faint); min-width: 80px; flex-shrink: 0; font-family: monospace; font-size: 10px; }
        .maiv-prop-val { color: var(--maiv-text-secondary); word-break: break-all; font-family: monospace; font-size: 10px; }
        .maiv-policy-tag {
          display: inline-block; font-size: 10px; font-weight: bold;
          padding: 2px 6px; border-radius: 3px; margin-top: 4px;
        }
        .maiv-policy-reject { background-color: var(--maiv-policy-reject-bg); color: var(--maiv-policy-reject-text); }
        .maiv-policy-quarantine { background-color: var(--maiv-policy-quarantine-bg); color: var(--maiv-policy-quarantine-text); }
        .maiv-policy-none { background-color: var(--maiv-policy-none-bg); color: var(--maiv-policy-none-text); }

        /* 認証強度警告: 認証 pass でも送信側の設定変更で解決できる弱さの表示
           （DMARC p=none の赤色ポリシー表示と同じ「改善促し」の位置づけ） */
        .maiv-strength-warn { color: var(--maiv-delay-warning); font-size: 10px; margin-top: 4px; }
        /* 受信サーバが検証していない DKIM 署名の注記（警告ではなく補足説明） */
        .maiv-dkim-unverified-note { color: var(--maiv-text-faint); font-size: 10px; margin-top: 4px; }

        /* ARC チェーン表示 */
        .maiv-arc-table { width: 100%; border-collapse: collapse; font-size: 11px; }
        .maiv-arc-table td { padding: 3px 6px; border-bottom: 1px solid var(--maiv-route-border); }
        .maiv-arc-chain-num { font-weight: bold; color: var(--maiv-text-strong); width: 30px; text-align: center; }
        .maiv-arc-domain { color: var(--maiv-text-secondary); }
        .maiv-arc-summary { color: var(--maiv-text-muted); font-family: monospace; font-size: 10px; }

        /* IPタイプ表示: 送達経路上の内部/外部ネットワーク判定 */
        .maiv-ip-tag { font-size: 10px; margin-left: 4px; }

        /* TLS表示: 送達経路上のホップ間暗号化状態（Received ヘッダ記載ベース） */
        .maiv-tls-tag { font-size: 10px; font-family: monospace; white-space: nowrap; }
        .maiv-tls-secure { color: var(--maiv-pass); }
        .maiv-tls-warn { color: var(--maiv-delay-warning); font-weight: bold; }
        .maiv-tls-danger { color: var(--maiv-fail); font-weight: bold; }
        .maiv-tls-unknown { color: var(--maiv-text-faint); }

        /* LINK SAFETY カード: フィッシング検知結果表示（4段階の severity） */
        .maiv-finding-critical {
          background-color: var(--maiv-align-ng-bg); color: var(--maiv-align-ng-text);
          font-weight: bold; padding: 5px 8px; border-radius: 4px; font-size: 11px;
          margin-bottom: 4px;
        }
        .maiv-finding-suspicious {
          background-color: var(--maiv-align-warn-bg); color: var(--maiv-align-warn-text);
          font-weight: bold; padding: 5px 8px; border-radius: 4px; font-size: 11px;
          margin-bottom: 4px;
        }
        /* 未信頼ドメイン: 警告より一段控えめな配色で、ユーザーが信頼表明すれば解消することを示唆 */
        .maiv-finding-untrusted {
          background-color: var(--maiv-untrusted-bg); color: var(--maiv-untrusted-text);
          font-weight: bold; padding: 5px 8px; border-radius: 4px; font-size: 11px;
          margin-bottom: 4px;
          display: flex; align-items: center; flex-wrap: wrap; gap: 6px;
        }
        /* プライバシー注意: 青灰色系の情報提供ニュアンス */
        .maiv-finding-privacy {
          background-color: var(--maiv-privacy-bg); color: var(--maiv-privacy-text);
          font-weight: normal; padding: 5px 8px; border-radius: 4px; font-size: 11px;
          margin-bottom: 4px;
        }
        .maiv-trust-btn {
          font-size: 10px; padding: 2px 8px; margin-left: 8px; border: 1px solid currentColor;
          border-radius: 3px; background: transparent; color: inherit; cursor: pointer;
          font-weight: normal; opacity: 0.8; vertical-align: middle;
        }
        .maiv-trust-btn:hover { opacity: 1; background: rgba(255,255,255,0.2); }

        /* カスタム確認ダイアログ */
        .maiv-confirm-overlay {
          position: fixed; top: 0; left: 0; right: 0; bottom: 0;
          background: rgba(0,0,0,0.5); z-index: 99999;
          display: flex; align-items: center; justify-content: center;
        }
        .maiv-confirm-box {
          background: var(--maiv-card-bg); border: 1px solid var(--maiv-card-border);
          border-radius: 8px; padding: 20px; max-width: 360px; width: 90%;
          box-shadow: 0 4px 20px rgba(0,0,0,0.3);
        }
        .maiv-confirm-text { font-size: 13px; color: var(--maiv-text-strongest); margin-bottom: 16px; line-height: 1.5; }
        .maiv-confirm-domain { font-weight: bold; color: #2196f3; }
        .maiv-confirm-buttons { display: flex; gap: 8px; justify-content: flex-end; }
        .maiv-confirm-buttons button {
          padding: 6px 16px; border-radius: 4px; font-size: 12px; cursor: pointer; border: 1px solid var(--maiv-card-border);
        }
        .maiv-confirm-cancel { background: transparent; color: var(--maiv-text-secondary); }
        .maiv-confirm-ok { background: #2196f3; color: #fff; border-color: #2196f3; }
        .maiv-link-domain-list { font-size: 11px; margin-top: 6px; }
        .maiv-link-domain-item { padding: 2px 0; display: flex; align-items: center; gap: 6px; }
        .maiv-link-domain-match { color: var(--maiv-pass); }
        .maiv-link-domain-mismatch { color: var(--maiv-align-warn-text); }
        .maiv-link-domain-trusted { color: #2196f3; }
        /* リンクテキスト偽装の実際のリンク先ドメイン: 赤色太字で危険性を強調 */
        .maiv-link-domain-danger { color: var(--maiv-fail); font-weight: bold; }

      `;

      // --- レポートテキスト生成補助関数 ---
      // 画面に表示している解析結果を、チケットシステムやメールに貼り付けやすい
      // プレーンテキストレポートへ整形する。クリップボード経由で外部ツールに
      // 渡ることを想定し、記号は ASCII 主体（警告マークは [!]）とする。
      const generateReportText = () => {
        const lines = [];

        lines.push("=== Mail Auth Info Viewer Report ===");
        lines.push("");

        // 総合判定: バッジ文言と判定理由タグ
        lines.push(`VERDICT: ${security.badgeText}`);
        if (security.verdictReasons.length > 0) {
          lines.push(`Reasons: ${security.verdictReasons.join(", ")}`);
        }
        lines.push("");

        // 認証結果セクション
        lines.push("AUTHENTICATION RESULTS");
        lines.push("----------------------");
        const spfDomain = authResults.spf.detail.domain || "-";
        const spfIp = authResults.spf.detail.ip ? `, ip: ${authResults.spf.detail.ip}` : "";
        lines.push(`SPF:   ${authResults.spf.status.toUpperCase()} (domain: ${spfDomain}${spfIp})`);

        // DKIM: 複数署名がある場合は署名ごとに「ドメイン=結果 (s=セレクタ)」で列挙
        const sigs = authResults.dkim.signatures || [];
        const dkimSummary = sigs.length > 0
          ? sigs.map(sig => `${sig.domain || "?"}=${sig.status}${sig.selector ? ` (s=${sig.selector})` : ""}`).join(", ")
          : "-";
        lines.push(`DKIM:  ${authResults.dkim.status.toUpperCase()} (${dkimSummary})`);
        // 受信サーバが検証結果を記録していない署名（判定には算入しない）
        const unverifiedSigs = authResults.dkim.unverifiedSignatures || [];
        if (authResults.dkim.status === "none" && unverifiedSigs.length > 0) {
          const list = unverifiedSigs.map(sig => `${sig.domain || "?"}${sig.selector ? ` (s=${sig.selector})` : ""}`).join(", ");
          lines.push(`DKIM signature present, not verified by receiving server: ${list}`);
        }

        const dmarcPolicy = authResults.dmarc.detail.policy || "-";
        lines.push(`DMARC: ${authResults.dmarc.status.toUpperCase()} (policy: ${dmarcPolicy})`);
        if (authResults.authServId) {
          lines.push(`Authserv-Id: ${authResults.authServId}`);
        }
        // 信頼できないソース（authserv-id 不一致の標準 A-R / ARC-AR）からの報告値。
        // 判定には算入していない旨を明記して情報提供する。
        const ru = authResults.reportedUnverified;
        if (ru && ru.any) {
          const parts = [];
          if (ru.spf) parts.push(`SPF:${ru.spf}`);
          if (ru.dkim) parts.push(`DKIM:${ru.dkim}`);
          if (ru.dmarc) parts.push(`DMARC:${ru.dmarc}`);
          lines.push(`Reported (unverified, not counted): ${parts.join(" ")}`);
        }
        // 転送サービスが記録した元送信者の認証結果（DMARC pass でなければグリーンを阻害）
        const ro = authResults.relayOriginal;
        if (ro && ro.present) {
          const roDomain = ro.fromDomain ? ` (${ro.fromDomain})` : "";
          lines.push(`Original sender (reported by forwarding service, unverified): SPF:${ro.spf} DKIM:${ro.dkim} DMARC:${ro.dmarc}${roDomain}`);
        }
        if (authResults.m365Internal) {
          lines.push("Note: Microsoft 365 internal delivery (SPF/DKIM/DMARC not applied)");
        }
        lines.push("");

        // アライメントセクション
        lines.push("ALIGNMENT");
        lines.push("---------");
        const al = authResults.alignment || {};
        lines.push(`SPF aligned:  ${al.spfAligned ? "yes" : "no"}`);
        lines.push(`DKIM aligned: ${al.dkimAligned ? "yes" : "no"}`);
        lines.push("");

        // 認証強度の弱さ（検出時のみセクションを出力）
        const strength = authResults.strength || { dkim: [], dmarc: [] };
        if (strength.dkim.length > 0 || strength.dmarc.length > 0) {
          lines.push("STRENGTH WARNINGS");
          lines.push("-----------------");
          for (const w of strength.dkim) {
            lines.push(`[!] DKIM ${w.type}: ${w.value}${w.domain ? ` (${w.domain}${w.selector ? `, s=${w.selector}` : ""})` : ""}`);
          }
          for (const w of strength.dmarc) {
            lines.push(`[!] DMARC ${w.type}: ${w.value}`);
          }
          lines.push("");
        }

        // 送信者情報セクション
        lines.push("SENDER IDENTITY");
        lines.push("---------------");
        // 表示名の偽装に使われた双方向制御文字は、貼り付け先で見た目を再現しないよう記号で示す
        // （Thunderbird の値では制御文字が空白に置き換えられているため、生ヘッダからデコードした表示名を使う）
        const reportBidiLocations = security.bidiSpoofLocations || [];
        if (envelope.headerFromName) {
          const reportName = reportBidiLocations.includes("displayName")
            ? revealBidiControls(security.bidiDisplayName)
            : envelope.headerFromName;
          lines.push(`Display Name:  ${reportName}`);
        }
        lines.push(`Header From:   ${envelope.headerFromAddress}`);
        lines.push(`Envelope From: ${envelope.envelopeFrom}`);
        if (envelope.isDisplayNameSpoofed) {
          lines.push("[!] Display name contains an email address from a different domain");
        }
        if (reportBidiLocations.length > 0) {
          const reportLocationText = { displayName: "display name", subject: "subject", body: "body", attachment: "attachment file name" };
          lines.push(`[!] Text reordered by a bidirectional override (RLO/LRO) in: ${reportBidiLocations.map(l => reportLocationText[l] || l).join(", ")}`);
        }
        // 国際化ドメインは Unicode 表記と ASCII 表記（Punycode）を併記し、偽装の根拠も記す
        const reportHomograph = (info) => {
          const reasonText = { mixed: "mixed scripts", whole: "look-alike characters of another script only", latin: "look-alike Latin characters" };
          const parts = (info.reasons || []).map(r => reasonText[r] || r);
          if (info.lookalikeOf) parts.push(`resembles ${info.lookalikeOf}`);
          const chars = (info.chars || []).map(c => `${c.ch} ${c.code}${c.script ? " " + c.script : ""}`).join(", ");
          const name = info.isIdn ? `${info.unicode} (${info.ascii})` : info.ascii;
          return `${name}${parts.length ? " - " + parts.join("; ") : ""}${chars ? " [" + chars + "]" : ""}`;
        };
        const sh = envelope.senderHomograph;
        if (sh && sh.isHomograph) {
          lines.push(`[!] Look-alike sender domain: ${reportHomograph(sh)}`);
        } else if (sh && sh.isIdn) {
          lines.push(`IDN sender domain: ${sh.unicode} (${sh.ascii})`);
        }
        if (envelope.isReplyToMismatch) {
          lines.push(`[!] Reply-To differs from sender: ${envelope.replyToAddress}`);
        }
        if (envelope.replyToHomograph) {
          lines.push(`[!] Look-alike Reply-To domain: ${reportHomograph(envelope.replyToHomograph)}`);
        }
        lines.push("");

        // 送達経路セクション（hop 構造: {from, by, date, ip, isInternal, tls}）
        lines.push("DELIVERY ROUTE");
        lines.push("--------------");
        if (routeHops.length > 0) {
          for (let i = 0; i < routeHops.length; i++) {
            const hop = routeHops[i];
            const label = (i === 0) ? "ORIGIN" : `HOP ${i + 1}`;
            const host = hop.from || hop.by || "(unknown)";
            const ipInfo = hop.ip ? ` [${hop.ip}]` : "";
            lines.push(`${label}: ${host}${ipInfo}`);
            if (hop.by && hop.from) lines.push(`  by:   ${hop.by}`);
            if (hop.date) lines.push(`  time: ${hop.date.toISOString()}`);
            if (hop.tls) {
              if (hop.tls.version) {
                lines.push(`  tls:  ${hop.tls.version}${hop.tls.cipher ? ` (${hop.tls.cipher})` : ""}`);
              } else if (hop.tls.encrypted === true) {
                lines.push("  tls:  encrypted (version unknown)");
              } else if (hop.tls.encrypted === false) {
                lines.push("  tls:  not recorded (plaintext protocol)");
              }
            }
          }
        } else {
          lines.push("(no route information)");
        }
        lines.push("");

        // リンク安全性セクション（findings 構造: {level, type, detail, targetDomain?}）
        lines.push("LINK SAFETY");
        lines.push("-----------");
        const lsFindings = (linkSafety && linkSafety.findings) || [];
        if (lsFindings.length > 0) {
          for (const f of lsFindings) {
            const domainInfo = f.targetDomain ? ` -> ${f.targetDomain}` : "";
            lines.push(`[${f.level.toUpperCase()}] ${f.detail}${domainInfo}`);
          }
        } else {
          lines.push("(no link findings)");
        }
        // QR コードの内容（URL は組織ドメイン単位、URL 以外は件数のみ）
        const reportQrDomains = (linkSafety && linkSafety.qrDomains) || new Map();
        for (const [domain, info] of reportQrDomains) {
          lines.push(`QR code -> ${domain} (x${info.count}${info.matchesFrom ? ", matches sender" : ""})`);
        }
        if (linkSafety && linkSafety.qrNonUrlCount > 0) {
          lines.push(`QR code (not a URL) x${linkSafety.qrNonUrlCount}`);
        }
        lines.push("");

        // 生成日時（ISO 8601 — タイムゾーン差異による誤読を防ぐ）
        lines.push(`Generated: ${new Date().toISOString()}`);

        return lines.join("\n");
      };

      // --- クリップボード書き込みヘルパー ---
      // メッセージ表示ペインの文書は mailbox:// / imap:// 等の非セキュアコンテキストで
      // 表示されるため、セキュアコンテキスト限定の navigator.clipboard が存在しない。
      // 利用可能ならそちらを使い、不可なら一時 textarea + document.execCommand("copy") に
      // フォールバックする（クリックというユーザー操作起点のため execCommand が許可される）。
      const writeToClipboard = async (text) => {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          try {
            await navigator.clipboard.writeText(text);
            return true;
          } catch { /* 権限拒否などの場合はフォールバックへ */ }
        }
        const helper = document.createElement("textarea");
        helper.value = text;
        // select() を効かせるため display:none は使わず、画面外へ不可視配置する
        helper.style.position = "fixed";
        helper.style.left = "-9999px";
        helper.style.top = "0";
        helper.setAttribute("readonly", "");
        document.body.appendChild(helper);
        helper.focus();
        helper.select();
        let ok = false;
        try { ok = document.execCommand("copy"); } catch { ok = false; }
        helper.remove();
        return ok;
      };

      // --- コンテナ作成 ---
      const container = document.createElement("div");
      container.className = "maiv-container";
      // コンパクト表示が有効なときは縮小用クラスを付与する。
      // 高さ圧縮は CSS 側（.maiv-container.maiv-compact）に集約しており、
      // ここではフラグに応じてクラスを足すだけに留める。
      if (compactMode) container.classList.add("maiv-compact");

      // --- ヘッダーバッジとドメイン表示 ---
      // バッジ横のドメイン表示: 常にヘッダFromドメインを表示
      // 認証成功時は「このドメインが認証済み」の意味、
      // それ以外は「このドメインを名乗っているメール」と人間が判断する材料
      // 国際化ドメインは Unicode 表記に ASCII 表記（Punycode）を併記し、見た目だけで判断させない
      const senderInfo = envelope.senderHomograph;
      const headerDomainText = (senderInfo && senderInfo.isIdn)
        ? escapeHTML(`${senderInfo.unicode} (${senderInfo.ascii})`)
        : escapeHTML(envelope.headerFromDomain);
      let mailingListTag = "";

      // メーリングリスト経由の場合、ヘッダにタグを追加
      if (envelope.isMailingList) {
        mailingListTag = `<span class="maiv-mailing-list-tag">📋 ${escapeHTML(msg("mailingListVia"))}</span>`;
      }

      // --- 判定理由サマリー: バッジの横に該当する全理由をピルタグで表示 ---
      let verdictReasonHTML = "";
      if (!security.isSecure && security.verdictReasons.length > 0) {
        // 認証系 ("SPF: softfail" 等) はそのまま表示、その他はローカライズ
        const reasonLabelMap = {
          "spf_align_fail": msg("verdictReasonSpfAlign"),
          "dkim_align_fail": msg("verdictReasonDkimAlign"),
          "domain_not_aligned": msg("verdictReasonDomainMismatch"),
          "display_name_spoofed": msg("verdictReasonSpoofing"),
          "sender_homograph": msg("verdictReasonSenderHomograph"),
          "reply_to_homograph": msg("verdictReasonReplyToHomograph"),
          "bidi_override": msg("verdictReasonBidiOverride"),
          "relay_original_unverified": msg("verdictReasonRelayOriginal"),
          "dkim_replay_risk": msg("verdictReasonDkimReplayRisk"),
          "phishing_suspicious": msg("verdictReasonSuspicious"),
          "link_untrusted": msg("verdictReasonUntrusted")
        };
        const defaultReasonClass = (security.badgeClass === "danger" || security.badgeClass === "phishing") ? "reason-danger" : "reason-warning";
        // 認証ステータスの深刻度別色分け
        const softStatuses = new Set(["none", "softfail", "neutral"]);
        const tags = security.verdictReasons.map(r => {
          // 認証系は "SPF: softfail" のようにコロンを含む → そのまま表示
          const label = r.includes(":") ? r : (reasonLabelMap[r] || r);
          let tagClass = defaultReasonClass;
          if (r.includes(":")) {
            // 認証系タグ: ステータスに応じて色を変える
            const status = r.split(":")[1].trim().toLowerCase();
            tagClass = softStatuses.has(status) ? "reason-warning" : "reason-danger";
          } else if (r === "link_untrusted") {
            // 未信頼リンクタグ: 警告より一段控えめな専用色
            tagClass = "reason-untrusted";
          }
          return `<span class="maiv-verdict-reason ${tagClass}">${escapeHTML(label)}</span>`;
        }).join("");
        verdictReasonHTML = `<span class="maiv-verdict-reasons-wrap">${tags}</span>`;
      }

      // --- 信頼できない報告値ピル ---
      // authserv-id 不一致で除外した標準 A-R / ARC-AR にしか結果が無い方式を、
      // 「受信サーバの報告値（未検証）」としてヘッダのピル列に控えめに表示する。
      // 判定・バッジ・各カードには一切影響しない情報提供。縦の高さを増やさないよう
      // 専用バナーは設けず既存ピル列に同居させ、全文の断り書きはツールチップに逃がす。
      // 先頭の ℹ️ アイコン・点線下線・ヘルプカーソルで「hover で説明が出る」ことを示す。
      let reportedUnverifiedTag = "";
      const ru = authResults.reportedUnverified;
      if (ru && ru.any) {
        const parts = [];
        if (ru.spf) parts.push(`SPF:${ru.spf}`);
        if (ru.dkim) parts.push(`DKIM:${ru.dkim}`);
        if (ru.dmarc) parts.push(`DMARC:${ru.dmarc}`);
        reportedUnverifiedTag =
          `<span class="maiv-reported-pill" title="${escapeHTML(msg("reportedUnverifiedNotice"))}">` +
          `ℹ️ ${escapeHTML(msg("reportedUnverifiedLabel"))} ${escapeHTML(parts.join(" "))}</span>`;
      }

      const headerHTML = `
        <div class="maiv-header" id="maiv-header-toggle" title="${escapeHTML(msg("toggleDetails"))}"
             aria-expanded="${security.shouldAutoExpand}" aria-controls="maiv-body-wrapper">
          <span class="maiv-badge ${security.badgeClass}">${security.badgeText}</span>
          <span class="maiv-header-domain">${headerDomainText}</span>
          ${mailingListTag}
          ${verdictReasonHTML}
          ${reportedUnverifiedTag}
          <span style="flex-grow:1;"></span>
          <button class="maiv-copy-btn" id="maiv-copy-btn" title="${escapeHTML(msg("copyButton"))}" type="button">📋 ${escapeHTML(msg("copyButton"))}</button>
          <span class="maiv-toggle-icon" id="maiv-toggle-icon" aria-hidden="true">▼</span>
        </div>
      `;

      // --- 認証カード生成ヘルパー ---
      const createAuthCard = (title, tooltip, data, detailHTML, expandedHTML, cardId) => {
        let icon = "❓";
        let sClass = "status-none";
        const displayStatus = data.status.toUpperCase();

        if (data.status === "pass") { icon = "✅"; sClass = "status-pass"; }
        else if (data.status === "fail") { icon = "❌"; sClass = "status-fail"; }
        else if (data.status === "softfail" || data.status === "neutral" || data.status === "none") { icon = "⚠️"; sClass = "status-none"; }
        else if (data.status === "temperror" || data.status === "permerror") { icon = "❌"; sClass = "status-fail"; }

        // authserv-id: ジャッジしたサーバのドメイン
        const authServLabel = authResults.authServId
          ? `<span style="color:var(--maiv-text-faint); font-size:10px; margin-left:4px;">(${escapeHTML(authResults.authServId)})</span>`
          : "";

        const hasExpanded = expandedHTML && expandedHTML.trim();
        return `
          <div class="maiv-card maiv-auth-card">
            <div class="maiv-card-title${hasExpanded ? ' maiv-collapsible' : ''}"${hasExpanded ? ` data-toggle="${cardId}"` : ''}
                 title="${escapeHTML(tooltip)}">${escapeHTML(title)}</div>
            <div class="maiv-status-row">
              <span class="maiv-status-icon">${icon}</span>
              <span class="${sClass}">${escapeHTML(displayStatus)}</span>
              ${authServLabel}
            </div>
            <div class="maiv-detail-text">${detailHTML}</div>
            ${hasExpanded ? `<div class="maiv-collapsible-body" id="${cardId}"><div class="maiv-expanded-detail">${expandedHTML}</div></div>` : ''}
          </div>
        `;
      };

      // --- 構造化データからHTML詳細を生成 ---
      // SPF カード詳細: ドメイン・IP・アライメント結果を表示
      const spfDetailHTML = (() => {
        const d = authResults.spf.detail;
        const al = authResults.alignment;
        const parts = [];
        if (d.domain) parts.push(`${escapeHTML(msg("labelDomain"))} ${escapeHTML(d.domain)}`);
        if (d.ip) parts.push(`${escapeHTML(msg("labelIpAddress"))} ${escapeHTML(d.ip)}`);
        // SPF アライメント: SPF が pass の場合のみ表示
        // pass 以外のとき「不一致」を出すのは誤解を招くため非表示にする
        if (al && authResults.spf.status === "pass") {
          const icon = al.spfAligned ? "✅" : "❌";
          const cls = al.spfAligned ? "maiv-align-pass" : "maiv-align-fail";
          const label = al.spfAligned ? msg("alignedLabel") : msg("notAlignedLabel");
          parts.push(`<div class="maiv-align-item" style="margin-top:4px;">${icon} <span class="${cls}">${escapeHTML(msg("labelSpfAlign"))} ${escapeHTML(label)}</span></div>`);
        }
        return parts.join("<br>");
      })();

      // DKIM カード詳細: 集約ドメイン・個別署名結果・アライメントを表示
      const dkimDetailHTML = (() => {
        const sigs = authResults.dkim.signatures || [];
        const getOrgDomain = window.getOrganizationalDomain || ((d) => d);
        const headerOrgDomain = envelope.headerOrgDomain;
        const authServLabel = authResults.authServId
          ? `<span style="color:var(--maiv-text-faint); font-size:10px; margin-left:4px;">(${escapeHTML(authResults.authServId)})</span>`
          : "";

        // 認証強度の弱さ警告（鍵長・アルゴリズム・署名範囲）。
        // 署名結果の有無に関わらず DKIM-Signature ヘッダから検出されるため、
        // 早期 return 経路を含むすべての表示パスの末尾に付加する
        const strengthTypeMsg = {
          "weak_key": msg("dkimWeakKeyLength"),
          "weak_algorithm": msg("dkimWeakAlgorithm"),
          "limited_scope": msg("dkimLimitedScope"),
          "unsigned_headers": msg("dkimUnsignedHeaders")
        };
        let strengthHTML = "";
        for (const w of (authResults.strength ? authResults.strength.dkim : [])) {
          const label = strengthTypeMsg[w.type] || w.type;
          // 署名単位の警告（署名対象ヘッダの不足）はセレクタも添え、どの署名についてか明示する
          const selectorInfo = w.selector ? `, s=${w.selector}` : "";
          const domainInfo = w.domain ? ` — ${w.domain}${selectorInfo}` : "";
          strengthHTML += `<div class="maiv-strength-warn">⚠️ ${escapeHTML(label)} (${escapeHTML(w.value)}${escapeHTML(domainInfo)})</div>`;
        }

        if (sigs.length === 0 || !sigs.some(s => s.domain)) {
          const st = authResults.dkim.status;

          // DKIM-Signature はあるが受信サーバの検証結果が無い場合は、「署名なし」と区別して
          // 「署名あり（未検証）」と表示する。色は none と同じ中立表示に留め、判定は変えない。
          // 署名ドメインは送信者が偽造できる値のため、未検証であることを必ず併記する
          const unverified = authResults.dkim.unverifiedSignatures || [];
          if (st === "none" && unverified.length > 0) {
            const sigLines = unverified.map(sig => {
              const parts = [`${escapeHTML(msg("dkimSignedUnverifiedDomain"))} ${escapeHTML(sig.domain || "?")}`];
              if (sig.selector) parts.push(`${escapeHTML(msg("labelSelector"))} ${escapeHTML(sig.selector)}`);
              return parts.join("<br>");
            });
            // ラベルが pass/none より長く、狭いカードでは authserv-id と並べると
            // ラベル自体が細切れに折り返すため、ラベルは改行させず authserv-id 側を次行へ回す
            return `
              <div class="maiv-status-row" style="flex-wrap:wrap;">
                <span class="maiv-status-icon">⚠️</span>
                <span class="status-none" style="white-space:nowrap;">${escapeHTML(msg("dkimSignedUnverified"))}</span>
                ${authServLabel}
              </div>
              <div class="maiv-detail-text">${sigLines.join('<div style="border-top:1px dashed var(--maiv-card-title-border); margin:6px 0;"></div>')}</div>
              <div class="maiv-dkim-unverified-note">${escapeHTML(msg("dkimSignedUnverifiedNote"))}</div>
              ${strengthHTML}
            `;
          }

          const emptyIcon = (st === "fail" || st === "permerror" || st === "temperror") ? "❌" : "⚠️";
          const emptyCls = (st === "fail" || st === "permerror" || st === "temperror") ? "status-fail" : "status-none";
          return `
            <div class="maiv-status-row">
              <span class="maiv-status-icon">${emptyIcon}</span>
              <span class="${emptyCls}">${escapeHTML(st.toUpperCase())}</span>
              ${authServLabel}
            </div>
            ${strengthHTML}
          `;
        }

        let html = "";
        for (let i = 0; i < sigs.length; i++) {
          const sig = sigs[i];
          if (!sig.domain) continue;
          if (i > 0) html += `<div style="border-top:1px dashed var(--maiv-card-title-border); margin:6px 0;"></div>`;

          const icon = sig.status === "pass" ? "✅" : (sig.status === "fail" ? "❌" : "⚠️");
          const sClass = sig.status === "pass" ? "status-pass" : (sig.status === "fail" ? "status-fail" : "status-none");

          // ステータス行（SPFと同じ maiv-status-row）
          html += `<div class="maiv-status-row"><span class="maiv-status-icon">${icon}</span><span class="${sClass}">${escapeHTML(sig.status.toUpperCase())}</span>${authServLabel}</div>`;
          // ドメイン・セレクタ・アライメントをSPFと同じ maiv-detail-text 内に配置
          const parts = [];
          parts.push(`${escapeHTML(msg("labelDomain"))} ${escapeHTML(sig.domain)}`);
          if (sig.selector) {
            parts.push(`${escapeHTML(msg("labelSelector"))} ${escapeHTML(sig.selector)}`);
          }
          // アライメント（passした署名のみ）— SPFと同じくparts内に含めてmaiv-detail-textの11pxを適用
          if (sig.status === "pass") {
            const sigOrgDomain = getOrgDomain(domainToAscii(sig.domain));
            const aligned = (sigOrgDomain === headerOrgDomain);
            const alIcon = aligned ? "✅" : "❌";
            const alCls = aligned ? "maiv-align-pass" : "maiv-align-fail";
            const alLabel = aligned ? msg("alignedLabel") : msg("notAlignedLabel");
            parts.push(`<div class="maiv-align-item" style="margin-top:4px;">${alIcon} <span class="${alCls}">${escapeHTML(msg("labelDkimAlign"))} ${escapeHTML(alLabel)}</span></div>`);
          }
          html += `<div class="maiv-detail-text">${parts.join("<br>")}</div>`;
        }
        return html + strengthHTML;
      })();

      const dmarcDetailHTML = (() => {
        const d = authResults.dmarc.detail;
        const parts = [];
        if (d.domain) parts.push(`${escapeHTML(msg("labelDomain"))} ${escapeHTML(d.domain)}`);
        if (d.policy) {
          let policyClass = "maiv-policy-none";
          if (d.policy === "reject") policyClass = "maiv-policy-reject";
          else if (d.policy === "quarantine") policyClass = "maiv-policy-quarantine";
          parts.push(`<span class="maiv-policy-tag ${policyClass}">${escapeHTML(msg("labelPolicy"))} ${escapeHTML(d.policy)}</span>`);
        }
        // 認証強度の弱さ警告（sp=none / pct<100）。
        // ポリシー本体が強くても部分的にしか効いていない状態を管理者に示す
        const dmarcStrengthMsg = {
          "weak_sp": msg("dmarcWeakSubpolicy"),
          "limited_pct": msg("dmarcLimitedPct")
        };
        for (const w of (authResults.strength ? authResults.strength.dmarc : [])) {
          const label = dmarcStrengthMsg[w.type] || w.type;
          parts.push(`<div class="maiv-strength-warn">⚠️ ${escapeHTML(label)} (${escapeHTML(w.value)})</div>`);
        }
        return parts.join("<br>");
      })();

      // 認証カード
      // --- 展開時の全プロパティHTML生成 ---
      // Authentication-Results 生セグメントから全 key=value ペアを抽出して表示
      const renderPropRow = (key, val) => {
        if (!val && val !== 0) return "";
        return `<div class="maiv-prop-row"><span class="maiv-prop-key">${escapeHTML(key)}</span><span class="maiv-prop-val">${escapeHTML(String(val))}</span></div>`;
      };

      // 生セグメントから全プロパティを抽出するジェネリックパーサー
      // "spf=pass (reason text) smtp.mailfrom=x smtp.helo=y" → [{key, val}, ...]
      const parseSegmentProps = (segment) => {
        if (!segment) return [];
        const props = [];
        // 括弧内のテキストを reason として先に抽出
        const reasonMatch = segment.match(/\(([^)]+)\)/);
        if (reasonMatch) props.push({ key: "reason", val: reasonMatch[1] });
        // 括弧部分を除去してから key=value を抽出（括弧内の = による誤マッチを防止）
        const cleaned = segment.replace(/\([^)]*\)/g, '');
        // クォート値対応: key="value with = signs" or key=unquoted_value
        // "=" の前後の空白も許す（RFC 8601 の CFWS）。許さないと "smtp.mailfrom= local=x@domain" のように
        // "=" の直後で折り返された値で、値の local-part 側をキーと取り違える。
        const propRegex = /([a-zA-Z][a-zA-Z0-9._-]*)\s*=\s*"([^"]*)"|([a-zA-Z][a-zA-Z0-9._-]*)\s*=\s*([^;\s"]+)/g;
        let m;
        while ((m = propRegex.exec(cleaned)) !== null) {
          const key = m[1] || m[3];
          const val = m[2] !== undefined ? m[2] : m[4];
          if (/^(spf|dkim|dmarc|arc|bimi)$/i.test(key)) continue;
          props.push({ key, val });
        }
        return props;
      };

      // SPF 展開: 生セグメントから全プロパティ
      const spfExpandedHTML = (() => {
        const props = parseSegmentProps(authResults.spf.detail.rawSegment);
        return props.map(p => renderPropRow(p.key, p.val)).join("");
      })();

      // DKIM 展開: 各署名の生セグメントから全プロパティ（常にドメイン見出し付き）
      const dkimExpandedHTML = (() => {
        const sigs = authResults.dkim.signatures || [];
        if (sigs.length === 0 || !sigs.some(s => s.domain)) return "";
        let html = "";
        for (const sig of sigs) {
          html += `<div style="font-weight:bold; margin-top:4px; margin-bottom:2px; font-size:10px;">${escapeHTML(sig.domain || "unknown")} (${escapeHTML(sig.status)})</div>`;
          const props = parseSegmentProps(sig.segment);
          html += props.map(p => renderPropRow(p.key, p.val)).join("");
        }
        return html;
      })();

      // DMARC 展開: 括弧内のポリシーパラメータを個別抽出
      const dmarcExpandedHTML = (() => {
        const seg = authResults.dmarc.detail.rawSegment;
        if (!seg) return "";
        let html = "";
        // 括弧内からポリシーパラメータを個別抽出
        const parenMatch = seg.match(/\(([^)]+)\)/);
        if (parenMatch) {
          const inner = parenMatch[1];
          const pMatch = inner.match(/(?:^|[\s])p=([^\s)]+)/i);
          const spMatch = inner.match(/\bsp=([^\s)]+)/i);
          const disMatch = inner.match(/\bdis=([^\s)]+)/i);
          const pctMatch = inner.match(/\bpct=([^\s)]+)/i);
          if (pMatch) html += renderPropRow("p", pMatch[1]);
          if (spMatch) html += renderPropRow("sp", spMatch[1]);
          if (disMatch) html += renderPropRow("dis", disMatch[1]);
          if (pctMatch) html += renderPropRow("pct", pctMatch[1]);
        }
        // 括弧外の key=value（header.from 等）。parseSegmentProps と同じく "=" の前後の空白を許す
        const cleaned = seg.replace(/\([^)]*\)/g, '');
        const propRegex = /([a-zA-Z][a-zA-Z0-9._-]*)\s*=\s*"([^"]*)"|([a-zA-Z][a-zA-Z0-9._-]*)\s*=\s*([^;\s"]+)/g;
        let m;
        while ((m = propRegex.exec(cleaned)) !== null) {
          const key = m[1] || m[3];
          const val = m[2] !== undefined ? m[2] : m[4];
          if (/^(dmarc)$/i.test(key)) continue;
          html += renderPropRow(key, val);
        }
        return html;
      })();

      const spfCard = createAuthCard(msg("cardTitleSpf"), msg("tooltipSpf"), authResults.spf, spfDetailHTML, spfExpandedHTML, "maiv-spf-detail");

      // DKIM カード: 署名ごとにステータス・ドメイン・セレクタ・アライメントを表示（集約行なし）
      const dkimCard = (() => {
        const hasExpanded = dkimExpandedHTML && dkimExpandedHTML.trim();
        return `
          <div class="maiv-card maiv-auth-card">
            <div class="maiv-card-title${hasExpanded ? ' maiv-collapsible' : ''}"${hasExpanded ? ' data-toggle="maiv-dkim-detail"' : ''}
                 title="${escapeHTML(msg("tooltipDkim"))}">${escapeHTML(msg("cardTitleDkim"))}</div>
            ${dkimDetailHTML}
            ${hasExpanded ? `<div class="maiv-collapsible-body" id="maiv-dkim-detail"><div class="maiv-expanded-detail">${dkimExpandedHTML}</div></div>` : ''}
          </div>
        `;
      })();

      const dmarcCard = createAuthCard(msg("cardTitleDmarc"), msg("tooltipDmarc"), authResults.dmarc, dmarcDetailHTML, dmarcExpandedHTML, "maiv-dmarc-detail");

      // --- アドレス＆アライメント表示 ---
      let alignmentWarningHTML = "";

      // ホモグラフ検査結果を「Unicode (ASCII) — 根拠 / 紛らわしい文字」の形で説明する
      const describeHomograph = (info) => {
        const reasonKey = { mixed: "homographReasonMixed", whole: "homographReasonWholeScript", latin: "homographReasonLatin" };
        const parts = (info.reasons || []).map(r => msg(reasonKey[r] || r));
        if (info.lookalikeOf) parts.push(`${msg("homographReasonResembles")} ${info.lookalikeOf}`);
        const chars = (info.chars || []).map(c => `"${c.ch}" ${c.code}${c.script ? " " + c.script : ""}`).join(", ");
        // ASCII 表記の併記は、Unicode 表記と異なる国際化ドメインの場合のみ
        return (info.isIdn ? `${info.unicode} (${info.ascii})` : info.ascii) +
          (parts.length ? " — " + parts.join(" / ") : "") +
          (chars ? ` [${chars}]` : "");
      };

      // 送信者ドメインのホモグラフ警告: 認証が通っていても送信者を誤認させる偽装のため、
      // 送信者情報カードの先頭で最も強い表示にする。紛らわしい兆候の無い国際化ドメインは
      // 表記の併記だけを情報として示す。
      if (senderInfo && senderInfo.isHomograph) {
        alignmentWarningHTML += `<div class="align-ng">${escapeHTML(msg("senderHomographWarning"))}<br>${escapeHTML(describeHomograph(senderInfo))}</div>`;
      } else if (senderInfo && senderInfo.isIdn) {
        alignmentWarningHTML += `<div class="align-info">${escapeHTML(msg("idnDomainInfo"))}: ${escapeHTML(`${senderInfo.unicode} (${senderInfo.ascii})`)}</div>`;
      }

      // 表示名なりすまし警告: 表示名に別ドメインのアドレスが埋め込まれている場合
      if (envelope.isDisplayNameSpoofed) {
        alignmentWarningHTML += `<div class="align-ng">${escapeHTML(msg("displayNameSpoofWarning"))}</div>`;
      }

      if (!envelope.isDomainAligned && envelope.envelopeFrom !== "Unknown") {
        if (envelope.isMailingList) {
          // メーリングリスト経由: 不一致の原因が転送である可能性を明示
          alignmentWarningHTML += `<div class="align-warn">📋 ${escapeHTML(msg("mailingListNote"))}</div>`;
        } else if (security.isSpfOk || security.isDkimOk) {
          // 認証は通っている: DMARCアライメント成立時は情報提供レベル、非成立時は警告
          alignmentWarningHTML += `<div class="align-warn">${escapeHTML(msg("alignMismatch"))}</div>`;
        } else {
          alignmentWarningHTML += `<div class="align-ng">${escapeHTML(msg("alignMismatch"))}</div>`;
        }
      } else if (envelope.isDomainAligned && (security.isSpfOk || security.isDkimOk)) {
        // ドメイン一致かつ認証も通っている場合はグリーン表示
        // （p=none等で総合判定がグリーンでなくても、認証自体は成功している）
        alignmentWarningHTML += `<div class="align-ok">${escapeHTML(msg("alignOk"))}</div>`;
      } else if (envelope.isDomainAligned && !authResults.m365Internal) {
        // ドメインは一致しているが認証が通っていない
        alignmentWarningHTML += `<div class="align-warn">${escapeHTML(msg("alignNotAuth"))}</div>`;
      }

      // Microsoft 365 組織内配送の注記: 組織外へ出ない配送には SPF/DKIM/DMARC が
      // そもそも適用されないため、「外部送信者を検証できなかった」とは区別して伝える。
      // バッジ・判定理由は変えない情報提供（組織内配送の信頼性を保証するものではない）。
      if (authResults.m365Internal) {
        alignmentWarningHTML += `<div class="align-info">${escapeHTML(msg("m365InternalNote"))}</div>`;
      }

      // 転送サービスが記録した元送信者の認証結果（未検証の報告値）
      const relayOriginal = authResults.relayOriginal;
      if (relayOriginal && relayOriginal.present) {
        const relayParts = `SPF:${relayOriginal.spf} DKIM:${relayOriginal.dkim} DMARC:${relayOriginal.dmarc}`;
        const relayDomain = relayOriginal.fromDomain ? ` (${relayOriginal.fromDomain})` : "";
        const relayCls = relayOriginal.dmarcPass ? "align-info" : "align-warn";
        alignmentWarningHTML += `<div class="${relayCls}" title="${escapeHTML(msg("relayOriginalAuthNotice"))}">` +
          `ℹ️ ${escapeHTML(msg("relayOriginalAuthLabel"))}: ${escapeHTML(relayParts + relayDomain)}</div>`;
      }

      // Reply-To 不一致警告: フィッシングで返信先を攻撃者に誘導する手口の可能性
      if (envelope.isReplyToMismatch) {
        alignmentWarningHTML += `<div class="align-warn">${escapeHTML(msg("replyToMismatch"))} (${escapeHTML(envelope.replyToAddress)})</div>`;
      }
      // Reply-To ドメインのホモグラフ警告: 返信先を偽装ドメインへ誘導する手口
      if (envelope.replyToHomograph) {
        alignmentWarningHTML += `<div class="align-ng">${escapeHTML(msg("replyToHomographWarning"))} (${escapeHTML(envelope.replyToHomograph.address)})<br>${escapeHTML(describeHomograph(envelope.replyToHomograph))}</div>`;
      }

      // 並びを変える上書き（RLO/LRO）による文字列偽装の警告。検出箇所を列挙する
      const bidiLocationLabels = {
        displayName: msg("bidiLocationDisplayName"),
        subject: msg("bidiLocationSubject"),
        body: msg("bidiLocationBody"),
        attachment: msg("bidiLocationAttachment")
      };
      const bidiLocations = security.bidiSpoofLocations || [];
      if (bidiLocations.length > 0) {
        const where = bidiLocations.map(loc => bidiLocationLabels[loc] || loc).join(", ");
        alignmentWarningHTML += `<div class="align-ng">${escapeHTML(msg("bidiOverrideWarning"))} (${escapeHTML(where)})</div>`;
      }

      // 表示名に偽装の上書きがある場合は、制御文字を ⟨RLO⟩ のような記号で見せ、
      // パネル上で偽装された見た目を再現しない（格納されている実際の並びを示す）。
      // Thunderbird の値では制御文字が空白に置き換えられているため、生ヘッダからデコードした表示名を使う
      const displayNameText = bidiLocations.includes("displayName")
        ? revealBidiControls(security.bidiDisplayName)
        : envelope.headerFromName;
      const displayNameHTML = envelope.headerFromName
        ? `<div class="address-row"><span class="address-label">${escapeHTML(msg("labelDisplayName"))}</span><span class="address-highlight">${escapeHTML(displayNameText)}</span></div>`
        : "";
      // エンベロープTo: 取得できない場合 (Unknown) は非表示
      const envelopeToHTML = envelope.envelopeTo && envelope.envelopeTo !== "Unknown"
        ? `<div class="address-row"><span class="address-label">${escapeHTML(msg("labelEnvelopeTo"))}</span><span class="address-highlight">${escapeHTML(envelope.envelopeTo)}</span></div>`
        : "";
      const addressHTML = `
        <div class="maiv-card">
          <div class="maiv-card-title" title="${escapeHTML(msg("tooltipAddress"))}">${escapeHTML(msg("cardTitleAddress"))}</div>
          ${displayNameHTML}
          <div class="address-row"><span class="address-label">${escapeHTML(msg("labelHeaderFrom"))}</span><span class="address-highlight">${escapeHTML(envelope.headerFromAddress)}</span></div>
          <div class="address-row"><span class="address-label">${escapeHTML(msg("labelEnvelopeFrom"))}</span><span class="address-highlight">${escapeHTML(envelope.envelopeFrom)}</span></div>
          ${envelopeToHTML}
          ${alignmentWarningHTML}
        </div>
      `;

      // --- 送達経路表示（常時カード表示、データなし時は空状態） ---
      let routeContentHTML = "";
      if (routeHops.length > 0) {
        let routeRows = "";
        for (let i = 0; i < routeHops.length; i++) {
          const hop = routeHops[i];
          const isFirst = (i === 0);

          // 前ホップとの時間差を計算して遅延を表示
          let delayStr = "";
          let delayClass = "maiv-delay-none";
          if (isFirst) {
            delayStr = "🚀";
            delayClass = "maiv-delay-origin";
          } else if (hop.date && routeHops[i - 1].date) {
            const diffMs = hop.date - routeHops[i - 1].date;
            const diffSec = Math.round(diffMs / 1000);
            if (diffSec < 0) { delayStr = `${diffSec}s`; delayClass = "maiv-delay-warning"; }
            else if (diffSec < 5) { delayStr = `${diffSec}s`; delayClass = "maiv-delay-normal"; }
            else if (diffSec < 30) { delayStr = `${diffSec}s`; delayClass = "maiv-delay-warning"; }
            else { delayStr = `${diffSec}s`; delayClass = "maiv-delay-danger"; }
          }

          // by ホスト名を表示用に整形
          const byDisplay = hop.by ? ` <span class="maiv-route-by">→ ${escapeHTML(hop.by)}</span>` : "";

          // IPアドレスタイプ (内部/外部) をアイコンとツールチップで表示
          let ipTag = "";
          if (hop.ip) {
            const ipIcon = hop.isInternal ? "🏠" : "🌐";
            ipTag = `<span class="maiv-ip-tag" title="${escapeHTML(hop.ip)}">${ipIcon}</span>`;
          }

          // TLS / 暗号化状態セル（このホップの Received ヘッダ記載に基づく）
          // ・バージョン記載あり → 🔒 + バージョン番号（TLS 1.0/1.1 は ⚠️ で旧版警告）
          // ・ESMTPS 等のプロトコル名のみ → 🔒（バージョン不明）
          // ・SMTP/ESMTP 等の平文プロトコル表記 → 🔓（暗号化の記録なし）
          // ・with 句なし（ローカル配送等） → 無印（判定材料がないだけで警告ではない）
          let tlsCell = "";
          const tls = hop.tls;
          if (tls && tls.version) {
            const verNum = tls.version.replace(/^TLS\s*/i, "");
            const isLegacy = /^1\.[01]$/.test(verNum);
            const tlsCls = isLegacy ? "maiv-tls-warn" : "maiv-tls-secure";
            const tlsIcon = isLegacy ? "⚠️" : "🔒";
            const tipParts = [tls.version];
            if (tls.cipher) tipParts.push(tls.cipher);
            tlsCell = `<span class="maiv-tls-tag ${tlsCls}" title="${escapeHTML(tipParts.join(" / "))}">${tlsIcon} ${escapeHTML(verNum)}</span>`;
          } else if (tls && tls.encrypted === true) {
            tlsCell = `<span class="maiv-tls-tag maiv-tls-secure" title="TLS">🔒</span>`;
          } else if (tls && tls.encrypted === false) {
            tlsCell = `<span class="maiv-tls-tag maiv-tls-danger" title="${escapeHTML(msg("tlsUnencrypted"))}">🔓</span>`;
          } else {
            tlsCell = `<span class="maiv-tls-tag maiv-tls-unknown" title="${escapeHTML(msg("tlsUnknown"))}">−</span>`;
          }

          const rowClass = isFirst ? "maiv-route-origin" : "maiv-route-hop";
          const timeDisplay = hop.date ? hop.date.toLocaleTimeString() : "";
          const label = isFirst ? `${msg("labelOrigin")} 🚀` : `#${i + 1}`;

          routeRows += `
            <tr class="${rowClass}">
              <td class="maiv-route-delay"><span class="${delayClass}">${delayStr}</span></td>
              <td>${escapeHTML(label)} ${ipTag}${byDisplay}</td>
              <td class="maiv-route-tls">${tlsCell}</td>
              <td class="maiv-route-time">${escapeHTML(timeDisplay)}</td>
            </tr>
          `;
        }

        // Envelope-To を末尾行に追加（取得できない場合は省略）
        if (envelope.envelopeTo && envelope.envelopeTo !== "Unknown") {
          routeRows += `
            <tr class="maiv-route-hop">
              <td class="maiv-route-delay"><span class="maiv-delay-none">📬</span></td>
              <td>${escapeHTML(msg("labelEnvelopeTo"))}: ${escapeHTML(envelope.envelopeTo)}</td>
              <td class="maiv-route-tls"></td>
              <td class="maiv-route-time"></td>
            </tr>
          `;
        }
        routeContentHTML = `<table class="maiv-route-table">${routeRows}</table>`;
      } else {
        routeContentHTML = `<div class="maiv-empty-state">${escapeHTML(msg("labelNone"))}</div>`;
      }
      const routeHTML = `
        <div class="maiv-card">
          <div class="maiv-card-title" title="${escapeHTML(msg("tooltipRoute"))}">${escapeHTML(msg("cardTitleRoute"))}</div>
          ${routeContentHTML}
        </div>
      `;

      // --- ARC チェーン表示（常時カード表示、データなし時は空状態） ---
      let arcContentHTML = "";
      if (arcChain.length > 0) {
        let arcRows = "";
        for (const chain of arcChain) {
          const cvIcon = (chain.cv === "pass" || chain.cv === "none") ? "✅" : (chain.cv === "fail" ? "❌" : "⚠️");
          const cvClass = (chain.cv === "pass" || chain.cv === "none") ? "status-pass" : (chain.cv === "fail" ? "status-fail" : "status-none");
          arcRows += `
            <tr>
              <td class="maiv-arc-chain-num">#${chain.i}</td>
              <td>${cvIcon} <span class="${cvClass}">${escapeHTML(chain.cv.toUpperCase())}</span></td>
              <td class="maiv-arc-domain">${escapeHTML(chain.domain)}</td>
              <td class="maiv-arc-summary">${escapeHTML(chain.authSummary)}</td>
            </tr>
          `;
        }
        arcContentHTML = `<table class="maiv-arc-table">${arcRows}</table>`;
      } else {
        arcContentHTML = `<div class="maiv-empty-state">${escapeHTML(msg("labelNone"))}</div>`;
      }
      const arcHTML = `
        <div class="maiv-card">
          <div class="maiv-card-title" title="${escapeHTML(msg("tooltipArc"))}">${escapeHTML(msg("cardTitleArc"))}</div>
          ${arcContentHTML}
        </div>
      `;

      // --- LINK SAFETY カード: フィッシング検知結果・リンクドメイン・リソースドメイン一覧（常時表示） ---
      const hasFindings = linkSafety && linkSafety.findings && linkSafety.findings.length > 0;
      const hasLinkDomains = linkSafety && linkSafety.linkDomains && linkSafety.linkDomains.size > 0;
      const hasResourceDomains = linkSafety && linkSafety.resourceDomains && linkSafety.resourceDomains.size > 0;
      // QR コードの内容（URL の組織ドメイン一覧、または URL 以外の内容の件数）
      const hasQrCodes = !!linkSafety && ((linkSafety.qrDomains && linkSafety.qrDomains.size > 0) || linkSafety.qrNonUrlCount > 0);

      let linkSafetyContentHTML = "";
      if (hasFindings || hasLinkDomains || hasResourceDomains || hasQrCodes) {
        let findingsHTML = "";
        if (hasFindings) {
          // レベル別のCSSクラスとアイコン
          // critical=🚨(赤) / suspicious=⚠️(橙) / untrusted=⚠️(黄/控えめ) / privacy=🕵️(青灰)
          const levelCls = {
            "critical": "maiv-finding-critical",
            "suspicious": "maiv-finding-suspicious",
            "untrusted": "maiv-finding-untrusted",
            "privacy": "maiv-finding-privacy"
          };
          const levelIcon = {
            "critical": "🚨",
            "suspicious": "⚠️",
            "untrusted": "⚠️",
            "privacy": "🕵️"
          };
          // 未信頼な外部リンクドメインが1つだけの場合、その findings 行から直接Trustできるようにする。
          // 複数ある場合はユーザーが意図せず一括信頼するリスクがあるため、下のドメイン一覧から個別操作を促す。
          const externalSet = linkSafety.externalLinkDomains || new Set();
          const untrustedSingleDomain = (externalSet.size === 1) ? Array.from(externalSet)[0] : null;
          for (const f of linkSafety.findings) {
            const cls = levelCls[f.level] || "maiv-finding-suspicious";
            const icon = levelIcon[f.level] || "⚠️";
            // untrusted レベルの行に、対象が1ドメインに特定できる場合のみワンクリック Trust ボタンを添える
            let inlineTrust = "";
            if (f.level === "untrusted" && untrustedSingleDomain &&
                !(trustedDomains && trustedDomains.has(untrustedSingleDomain))) {
              inlineTrust = ` <button class="maiv-trust-btn" data-domain="${escapeHTML(untrustedSingleDomain)}">${escapeHTML(msg("trustDomainButton"))} ${escapeHTML(untrustedSingleDomain)}</button>`;
            }
            findingsHTML += `<div class="${cls}">${icon} ${escapeHTML(f.detail)}${inlineTrust}</div>`;
          }
        }

        // ドメイン一覧のレンダリングヘルパー
        // showTrust: trueの場合、未信頼かつHeader From不一致のドメインに「信頼」ボタンを表示
        // extraItemsHTML: ドメイン行の後ろに添える行（エスケープ済みの HTML）。ドメインが無くてもこれがあれば表示する
        const renderDomainList = (title, domains, deceptive, trackers, showTrust, extraItemsHTML = "") => {
          if ((!domains || domains.size === 0) && !extraItemsHTML) return "";
          let items = "";
          const sorted = Array.from((domains || new Map()).entries())
            .sort((a, b) => {
              const aD = deceptive && deceptive.has(a[0]) ? 2 : 0;
              const bD = deceptive && deceptive.has(b[0]) ? 2 : 0;
              const aM = a[1].matchesFrom ? 0 : 1;
              const bM = b[1].matchesFrom ? 0 : 1;
              return (bD + bM) - (aD + aM);
            });
          for (const [domain, info] of sorted) {
            let icon, cls;
            const isTrusted = trustedDomains && trustedDomains.has(domain);
            if (deceptive && deceptive.has(domain)) {
              icon = "💀"; cls = "maiv-link-domain-danger";
            } else if (info.matchesFrom) {
              icon = "✅"; cls = "maiv-link-domain-match";
            } else if (isTrusted) {
              icon = "🛡️"; cls = "maiv-link-domain-trusted";
            } else {
              icon = "⚠️"; cls = "maiv-link-domain-mismatch";
            }
            const trackerMark = trackers && trackers.has(domain) ? " 🕵️" : "";
            // 「信頼」ボタン: 任意のリンク警告(critical/suspicious/untrusted)検出時、未信頼かつ不一致ドメインに表示
            const trustBtn = (showTrust && hasFindings && !info.matchesFrom && !isTrusted)
              ? ` <button class="maiv-trust-btn" data-domain="${escapeHTML(domain)}">${escapeHTML(msg("trustDomainButton"))}</button>`
              : "";
            items += `<div class="maiv-link-domain-item">${icon} <span class="${cls}">${escapeHTML(domain)}</span>${trackerMark} <span style="color:var(--maiv-text-faint);">(×${info.count})</span>${trustBtn}</div>`;
          }
          return `
            <div class="maiv-link-domain-list">
              <div style="font-weight:bold; margin-bottom:4px; color:var(--maiv-text-secondary);">${escapeHTML(title)}</div>
              ${items}${extraItemsHTML}
            </div>
          `;
        };

        const deceptive = linkSafety.deceptiveDomains || new Set();
        const trackers = linkSafety.trackingPixelDomains || new Set();
        const linkListHTML = renderDomainList(msg("linkDomainListTitle"), linkSafety.linkDomains, deceptive, null, true);
        const resourceListHTML = renderDomainList(msg("resourceDomainListTitle"), linkSafety.resourceDomains, null, trackers, false);
        // QR コードの一覧。信頼リストでは QR の警告が解消しないため、ここには「信頼」ボタンを出さない。
        // URL 以外の内容は判定に影響しないため、件数のみを添える。
        const qrNonUrlHTML = (linkSafety.qrNonUrlCount > 0)
          ? `<div class="maiv-link-domain-item">ℹ️ ${escapeHTML(msg("qrCodeNonUrl"))} <span style="color:var(--maiv-text-faint);">(×${linkSafety.qrNonUrlCount})</span></div>`
          : "";
        const qrListHTML = hasQrCodes
          ? renderDomainList(msg("qrCodeListTitle"), linkSafety.qrDomains, deceptive, null, false, qrNonUrlHTML)
          : "";
        const domainListsHTML = linkListHTML + resourceListHTML + qrListHTML;
        const hasDomainLists = domainListsHTML.trim().length > 0;

        // findings があればドメイン一覧もデフォルト展開
        const expandDomains = hasFindings;
        const expandedCls = expandDomains ? " maiv-expanded" : "";

        linkSafetyContentHTML = findingsHTML +
          (hasDomainLists ? `<div class="maiv-collapsible-body${expandedCls}" id="maiv-link-safety-detail">${domainListsHTML}</div>` : "");
      } else {
        linkSafetyContentHTML = `<div class="maiv-empty-state">${escapeHTML(msg("labelNone"))}</div>`;
      }

      // ドメイン一覧がある場合はタイトルをトグル化、findings時はデフォルト展開
      const hasExpandableLinkSafety = (hasLinkDomains || hasResourceDomains || hasQrCodes);
      const linkSafetyExpandedCls = (hasExpandableLinkSafety && hasFindings) ? " maiv-expanded" : "";
      const linkSafetyHTML = `
        <div class="maiv-card">
          <div class="maiv-card-title${hasExpandableLinkSafety ? ' maiv-collapsible' + linkSafetyExpandedCls : ''}"${hasExpandableLinkSafety ? ' data-toggle="maiv-link-safety-detail"' : ''} title="${escapeHTML(msg("tooltipLinkSafety"))}">${escapeHTML(msg("cardTitleLinkSafety"))}</div>
          ${linkSafetyContentHTML}
        </div>
      `;

      // --- 最終マークアップの組み立て ---
      const markup = `
        ${headerHTML}
        <div class="maiv-body-wrapper" id="maiv-body-wrapper">
          <div class="maiv-body-inner">
            <div class="maiv-body-content">
              <div class="maiv-grid">
                ${addressHTML}
                ${spfCard}
                ${dkimCard}
                ${dmarcCard}
              </div>
              <div class="maiv-grid-bottom">
                ${routeHTML}
                ${arcHTML}
                ${linkSafetyHTML}
              </div>
            </div>
          </div>
        </div>
      `;

      const doc = new DOMParser().parseFromString(markup, "text/html");
      container.replaceChildren(...doc.body.childNodes);

      // ■ Shadow DOM によるCSS隔離
      // HTMLメール側のCSS (例: * { font-size: 20px !important; }) がアドオンUIに
      // 影響しないよう、Shadow DOM でカプセル化する。
      // mode: "closed" により外部からの shadow root への参照も遮断する。
      const hostId = "maiv-shadow-host";
      let host = document.getElementById(hostId);
      if (host) host.remove();
      host = document.createElement("div");
      host.id = hostId;

      // ■ ホスト要素のレイアウト固定
      // Shadow DOM が隔離するのは内部のスタイルだけで、ホスト要素自身の箱は
      // 親要素やメール側 CSS のレイアウト指定を受ける。例えば崩れた HTML メールで
      // 文書途中に現れた <body style="max-width:480px"> の属性は、HTML の構文解析
      // ルールにより本来の body 要素に合流するため、body 内に置いたダッシュボードが
      // その幅に閉じ込められて右側が切れてしまう。
      // そこでホストは body の中ではなく <html> 直下（<body> の直前）に置き、
      // メールが body に与えた幅・余白・配置の影響を受けないようにする。
      // さらに `div { max-width: ... !important }` のようにメール側 CSS がホストを
      // 直接対象にした場合にも負けないよう、レイアウトに関わる指定をインラインの
      // !important で固定する（インラインの !important はページ側のどの指定にも優先する）。
      // 余白は body の既定余白（8px）相当とし、従来の見た目を保つ。
      // メールの表示そのもの（body の属性やスタイル）には一切手を加えない。
      const hostLayout = {
        "display": "block",
        "position": "static",
        "float": "none",
        "box-sizing": "border-box",
        "width": "auto",
        "min-width": "0",
        "max-width": "none",
        "height": "auto",
        "max-height": "none",
        "margin": "8px 8px 0 8px",
        "padding": "0",
        "transform": "none",
        "visibility": "visible",
        "opacity": "1"
      };
      for (const [prop, value] of Object.entries(hostLayout)) {
        host.style.setProperty(prop, value, "important");
      }
      if (document.body && document.body.parentNode === document.documentElement) {
        document.documentElement.insertBefore(host, document.body);
      } else {
        // body が存在しない・html 直下にない特殊な文書では従来どおり先頭へ挿入する
        (document.body || document.documentElement).insertAdjacentElement("afterbegin", host);
      }

      const shadow = host.attachShadow({ mode: "closed" });
      shadow.appendChild(style);
      shadow.appendChild(container);

      // --- アコーディオンの開閉インタラクション ---
      const headerToggle = container.querySelector('#maiv-header-toggle');
      const bodyWrapper = container.querySelector('#maiv-body-wrapper');
      const toggleIcon = container.querySelector('#maiv-toggle-icon');

      // 開閉状態を切り替え、aria-expanded 属性も同期させる共通関数
      const togglePanel = () => {
        const isExpanded = bodyWrapper.classList.toggle('expanded');
        toggleIcon.classList.toggle('expanded');
        headerToggle.setAttribute('aria-expanded', isExpanded);
      };

      // マウスクリックによる開閉（コピーボタンクリックは除外）
      headerToggle.addEventListener('click', (e) => {
        if (e.target.closest('.maiv-copy-btn')) return;
        togglePanel();
      });

      // --- コピーボタンハンドラー ---
      const copyBtn = container.querySelector('#maiv-copy-btn');
      if (copyBtn) {
        copyBtn.addEventListener('click', async (e) => {
          e.stopPropagation();
          let ok = false;
          try {
            const reportText = generateReportText();
            ok = await writeToClipboard(reportText);
          } catch (err) {
            console.error("MailAuthInfoViewer: Failed to copy to clipboard", err);
            ok = false;
          }
          // 成否をボタン上で2秒間フィードバックして元の表記に戻す
          copyBtn.textContent = ok ? `✅ ${msg("copiedSuccess")}` : `❌ ${msg("copiedFailed")}`;
          setTimeout(() => {
            copyBtn.textContent = `📋 ${msg("copyButton")}`;
          }, 2000);
        });
      }

      // --- カード内折りたたみセクションの開閉 ---
      // data-toggle 属性を持つ要素をクリックすると、対応するIDの折りたたみボディを開閉する
      container.addEventListener('click', (e) => {
        const toggler = e.target.closest('[data-toggle]');
        if (!toggler) return;
        // メインヘッダのクリックイベントと衝突しないよう、ヘッダ内のトグルは除外
        if (toggler.closest('#maiv-header-toggle')) return;
        const targetId = toggler.getAttribute('data-toggle');
        const target = container.querySelector('#' + targetId);
        if (!target) return;
        toggler.classList.toggle('maiv-expanded');
        target.classList.toggle('maiv-expanded');
      });

      // --- 「信頼」ボタン ---
      // findings 行のインラインTrust、ドメイン一覧内のTrust、どちらも同じハンドラで処理する
      container.addEventListener('click', async (e) => {
        const btn = e.target.closest('.maiv-trust-btn');
        if (!btn) return;
        e.stopPropagation();
        const domain = btn.getAttribute('data-domain');
        if (!domain) return;

        // Shadow DOM内カスタム確認ダイアログ（DOM APIで構築）
        const confirmText = msg("trustDomainConfirm").replace("{domain}", domain);
        const overlay = document.createElement("div");
        overlay.className = "maiv-confirm-overlay";

        const box = document.createElement("div");
        box.className = "maiv-confirm-box";

        const textEl = document.createElement("div");
        textEl.className = "maiv-confirm-text";
        textEl.textContent = confirmText;

        const buttons = document.createElement("div");
        buttons.className = "maiv-confirm-buttons";

        const cancelBtn = document.createElement("button");
        cancelBtn.className = "maiv-confirm-cancel";
        cancelBtn.textContent = "Cancel";

        const okBtn = document.createElement("button");
        okBtn.className = "maiv-confirm-ok";
        okBtn.textContent = "OK";

        buttons.appendChild(cancelBtn);
        buttons.appendChild(okBtn);
        box.appendChild(textEl);
        box.appendChild(buttons);
        overlay.appendChild(box);
        container.appendChild(overlay);

        const result = await new Promise(resolve => {
          okBtn.addEventListener('click', () => resolve(true));
          cancelBtn.addEventListener('click', () => resolve(false));
          overlay.addEventListener('click', (ev) => { if (ev.target === overlay) resolve(false); });
        });
        overlay.remove();
        if (!result) return;

        try {
          const stored = await browser.storage.local.get("trustedDomains");
          const list = stored.trustedDomains || [];
          if (!list.includes(domain)) {
            list.push(domain);
            await browser.storage.local.set({ trustedDomains: list });
          }
          btn.textContent = msg("trustDomainAdded");
          btn.disabled = true;
          btn.style.opacity = "0.5";
        } catch (err) {
          console.error("MailAuthInfoViewer: Failed to save trusted domain", err);
        }
      });

      // 「安全」以外の場合はアニメーション付き自動展開
      if (security.shouldAutoExpand) {
        setTimeout(() => {
          bodyWrapper.classList.add('expanded');
          toggleIcon.classList.add('expanded');
          headerToggle.setAttribute('aria-expanded', 'true');
        }, 50);
      }
    };

    // =========================================================
    // メイン処理: データ取得 → 解析 → UI構築
    // =========================================================
    const resp = await browser.runtime.sendMessage({ command: "getMessageDetails" });
    if (resp.error || !resp.fullMessage) return;

    const fullMsg = resp.fullMessage;
    const msgHeader = resp.messageHeader || {};
    const headers = fullMsg.headers || {};

    // ■ MIME パートの一覧（画像パートの有無と添付ファイル名の検査に使う）
    const allParts = [];
    const collectParts = (parts) => {
      for (const part of (parts || [])) {
        allParts.push(part);
        if (part.parts) collectParts(part.parts);
      }
    };
    collectParts(fullMsg.parts);

    // ■ QR コードの読み取りを開始（本文に埋め込まれた画像・画像パートがある場合のみ）
    //    画像の取り出しとデコードは background が行う（添付の取得 API とデコーダは background 側にある）。
    //    外部サーバ上の画像は取得しない（リモートコンテンツを読み込まない Thunderbird の方針を守るため）。
    //    パネルの表示を遅らせないよう、生ヘッダの取得や各解析と並行して進め、判定の直前で結果を待つ。
    //    読み取りに失敗・時間切れの場合は QR コード無しとして扱う。
    //    QR コード画像は小さい（実メールの調査で最大 338 KB）ため、1 MB を超える画像（写真等）は読み取らない。
    //    読み取れる画像が無いメールでは background に依頼しない（大きな写真添付のメールで表示を遅らせない）。
    //    （この上限は background.js の QR_MAX_BYTES と同じ値にそろえる）
    const QR_MAX_IMAGE_BYTES = 1024 * 1024;
    const hasImageParts = allParts.some(p => /^image\/(png|jpe?g|gif|webp|bmp)$/i.test(p.contentType || "") &&
                                             !(p.size > QR_MAX_IMAGE_BYTES));
    const hasDataImages = allParts.some(p => /^text\/html$/i.test(p.contentType || "") &&
                                             typeof p.body === "string" && /data:image\//i.test(p.body));
    const qrScan = (hasImageParts || hasDataImages)
      ? Promise.race([
          browser.runtime.sendMessage({ command: "scanQrCodes" }),
          new Promise(resolve => setTimeout(() => resolve(null), 5000))
        ])
          .then(qrResp => (qrResp && Array.isArray(qrResp.qrCodes)) ? qrResp.qrCodes : [])
          .catch(() => [])
      : Promise.resolve([]);

    // ■ 信頼済みドメインのホワイトリスト読み込み
    let trustedDomains = new Set();
    try {
      const stored = await browser.storage.local.get("trustedDomains");
      if (stored.trustedDomains && Array.isArray(stored.trustedDomains)) {
        trustedDomains = new Set(stored.trustedDomains);
      }
    } catch { /* storage未対応環境ではスキップ */ }

    // ■ コンパクト表示設定の読み込み（options 画面で切り替え）
    //    通知バーの高さを抑えたいユーザー向けの表示オプション。判定には影響せず、
    //    未設定／storage 未対応環境では既定の通常表示にフォールバックする。
    let compactMode = false;
    try {
      const stored = await browser.storage.local.get("compactMode");
      compactMode = stored.compactMode === true;
    } catch { /* storage未対応環境では通常表示 */ }

    // ■ 生ヘッダ順序の取得
    //    最上段 Received の受信ホストが PROVIDER_INGRESS_RULES のプロバイダである場合に加え、
    //    汎用経路でも A-R・Received-SPF の位置を検証するため（selectGenericAR / pickReceivedSpf）、
    //    生ヘッダを background 経由で取得する。Received-SPF だけのメールも、補完に使う Received-SPF の位置検証に要る。
    //    さらに、件名・差出人名・添付ファイル名の双方向制御文字（RLO 等）の検査にも生の値を使う。
    //    Thunderbird がデコードして渡す値からは制御文字が空白に置き換えられており、生の値でしか検査できないため、
    //    メッセージ全体の読み込みを伴うが、A-R 等の有無に関わらずすべてのメールで取得する。
    //    取得に失敗した場合は null のまま進め、A-R を信頼しない（安全側）。
    let rawHeaderOrder = null;
    // 各 MIME パートの Content-Type / Content-Disposition のうち name / filename を含む行（エンコードされたまま）
    let rawPartNameHeaders = null;
    try {
      const rawResp = await browser.runtime.sendMessage({ command: "getRawHeaders" });
      if (rawResp && Array.isArray(rawResp.partNameHeaders)) rawPartNameHeaders = rawResp.partNameHeaders;
      if (rawResp && typeof rawResp.rawHeaders === "string") {
        // 折り返し行（先頭が空白）を直前のヘッダに連結し、上から順に {name, value} へ分解する
        rawHeaderOrder = [];
        for (const line of rawResp.rawHeaders.split(/\r?\n/)) {
          if (/^[ \t]/.test(line) && rawHeaderOrder.length > 0) {
            rawHeaderOrder[rawHeaderOrder.length - 1].value += " " + line.trim();
            continue;
          }
          const idx = line.indexOf(":");
          if (idx <= 0) continue;
          rawHeaderOrder.push({ name: line.slice(0, idx).trim().toLowerCase(), value: line.slice(idx + 1).trim() });
        }
      }
    } catch { /* 取得できない環境ではプロバイダ固有ルールを適用しない */ }

    const envelope = parseEnvelope(fullMsg, headers, msgHeader, trustedDomains);
    const authResults = parseAuthResults(headers, envelope, rawHeaderOrder);
    const routeHops = parseRoute(headers);
    const arcChain = parseArcChain(headers);
    const bodyContent = parseMessageBody(fullMsg);
    // QR コードの読み取り結果（冒頭で開始した読み取りの完了をここで待つ）
    const qrCodes = await qrScan;

    // ■ 双方向テキストの上書き（RLO/LRO）による文字列偽装の検査
    //    件名・差出人名・添付ファイル名は、生ヘッダから自前でデコードした値で検査する
    //    （Thunderbird がデコードして渡す値は制御文字が空白に置き換えられているため）。
    //    生ヘッダを取得できなかった場合だけ、Thunderbird の値で検査する。
    const rawHeaderValue = (name) => (rawHeaderOrder || []).find(h => h.name === name)?.value;
    const rawFrom = rawHeaderValue("from");
    const rawSubject = rawHeaderValue("subject");
    // 差出人は "表示名 <アドレス>" のうち表示名の部分（アドレスだけの場合は全体）を使う
    const rawDisplayName = rawFrom !== undefined
      ? (decodeMimeWords(rawFrom).replace(/<[^<>]*>\s*$/, "").trim().replace(/^"(.*)"$/, "$1") || decodeMimeWords(rawFrom))
      : null;
    const bidiDisplayName = rawDisplayName !== null ? rawDisplayName : envelope.headerFromName;
    const subjectText = rawSubject !== undefined ? decodeMimeWords(rawSubject) : (msgHeader.subject || headers["subject"]?.[0] || "");
    const attachmentNames = rawPartNameHeaders !== null
      ? rawPartNameHeaders.flatMap(extractMimeFileNames)
      : allParts.map(p => p.name).filter(Boolean);
    const bidiSpoof = {
      locations: detectBidiOverrideSpoofing(bidiDisplayName, subjectText, bodyContent, attachmentNames),
      // 偽装の箇所を示すための、制御文字を含んだままの表示名（Thunderbird の値では制御文字が消えている）
      displayName: bidiDisplayName
    };

    const linkSafety = analyzeLinkSafety(bodyContent, envelope.headerOrgDomain, trustedDomains, qrCodes);
    const security = determineSecurityStatus(authResults, envelope.isDomainAligned, envelope.envelopeFrom, envelope.isDisplayNameSpoofed, linkSafety, envelope.senderHomograph, envelope.replyToHomograph, bidiSpoof);

    buildUI(envelope, authResults, routeHops, security, arcChain, linkSafety, trustedDomains, compactMode);

  } catch (e) {
    console.error("MailAuthInfoViewer Error:", e);
  }
})();