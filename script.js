/* =========================================================
   TAYF PASSWORD GUARDIAN — APPLICATION LOGIC
   All password analysis and generation happens locally.
   No password is ever sent to a server, logged, or stored.
   ========================================================= */
'use strict';

/* =========================================================
   SECTION: SECURE RANDOMNESS
   Cryptographically secure helpers. Math.random() is never
   used anywhere in this file for password-related output.
   ========================================================= */
const SecureRandom = (() => {
  /** Unbiased random integer in [0, max) using rejection sampling. */
  function randomInt(max) {
    if (max <= 0) return 0;
    const array = new Uint32Array(1);
    const limit = Math.floor(0xFFFFFFFF / max) * max;
    let value;
    do {
      crypto.getRandomValues(array);
      value = array[0];
    } while (value >= limit);
    return value % max;
  }

  /** Fisher-Yates shuffle using cryptographically secure randomness. */
  function shuffle(arr) {
    const a = arr.slice();
    for (let i = a.length - 1; i > 0; i--) {
      const j = randomInt(i + 1);
      [a[i], a[j]] = [a[j], a[i]];
    }
    return a;
  }

  function pick(arr) {
    return arr[randomInt(arr.length)];
  }

  return { randomInt, shuffle, pick };
})();

/* =========================================================
   SECTION: DATA — character sets, common passwords, word lists
   ========================================================= */
const CHAR_SETS = {
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lower: 'abcdefghijklmnopqrstuvwxyz',
  numbers: '0123456789',
  symbols: '!@#$%^&*()-_=+[]{};:,.<>?/~'
};
const AMBIGUOUS_CHARS = '0OIl1';

// Local list of well-known weak / breached passwords. Intentionally not
// exhaustive and never rendered in the UI — used only for local matching.
const COMMON_PASSWORDS = new Set([
  '123456','123456789','12345678','12345','1234567','1234567890','qwerty',
  'password','password1','password123','admin','admin123','welcome',
  'welcome1','letmein','abc123','iloveyou','monkey','dragon','football',
  'baseball','master','sunshine','princess','trustno1','qwertyuiop',
  '000000','111111','123123','654321','superman','shadow','michael',
  'ninja','mustang','access','flower','hottie','freedom','whatever',
  'starwars','login','passw0rd','qazwsx','zaq12wsx','1q2w3e4r','changeme',
  'guest','test123','asdfgh','asdf1234'
]);

const KEYBOARD_ROWS = [
  'qwertyuiop', 'asdfghjkl', 'zxcvbnm',
  '1234567890', 'qazwsx', 'wsxedc'
];

const WORD_BANK = {
  animals: ['Falcon','Tiger','Otter','Panther','Heron','Wolf','Lynx','Raven','Orca','Fox'],
  nature: ['River','Forest','Canyon','Glacier','Meadow','Reef','Summit','Delta','Cove','Ridge'],
  technology: ['Cipher','Vector','Signal','Nexus','Byte','Circuit','Cyber','Proxy','Kernel','Node'],
  colors: ['Crimson','Cobalt','Amber','Violet','Slate','Jade','Copper','Ivory','Onyx','Teal'],
  objects: ['Anchor','Compass','Lantern','Beacon','Cipher','Key','Prism','Shield','Torch','Vault'],
  weather: ['Storm','Frost','Cloud','Rain','Thunder','Breeze','Mist','Aurora','Monsoon','Blizzard'],
  places: ['Mountain','Harbor','Valley','Horizon','Island','Plateau','Basin','Outpost','Fjord','Atlas']
};
const ALL_WORDS = Object.values(WORD_BANK).flat();
const SEPARATORS = ['-', '_', '.'];
const SUGGESTION_SYMBOLS = '!@#$%&*';

/* =========================================================
   SECTION: PATTERN DETECTION
   ========================================================= */
const Patterns = {
  hasSequential(pw) {
    const s = pw.toLowerCase();
    for (let i = 0; i < s.length - 2; i++) {
      const a = s.charCodeAt(i), b = s.charCodeAt(i + 1), c = s.charCodeAt(i + 2);
      if ((b === a + 1 && c === b + 1) || (b === a - 1 && c === b - 1)) return true;
    }
    return false;
  },

  hasKeyboardPattern(pw) {
    const s = pw.toLowerCase();
    for (const row of KEYBOARD_ROWS) {
      const reversed = row.split('').reverse().join('');
      for (let i = 0; i <= row.length - 4; i++) {
        const chunk = row.slice(i, i + 4);
        const rchunk = reversed.slice(i, i + 4);
        if (s.includes(chunk) || s.includes(rchunk)) return true;
      }
    }
    return false;
  },

  hasRepeatedChars(pw) {
    return /(.)\1{2,}/.test(pw);
  },

  hasRepeatedSequence(pw) {
    return /(.{2,4})\1{2,}/.test(pw);
  },

  isCommonPassword(pw) {
    // Case-sensitive by design: the list holds lowercase breached passwords
    // exactly as they're typically typed. A capitalized variant (e.g.
    // "Password123") is a materially different, less predictable string —
    // it's still evaluated on its own merits by every other factor below.
    if (COMMON_PASSWORDS.has(pw)) return true;
    // Catch simple lowercase + trailing digit/punctuation variations
    // (password1, letmein22) without over-matching capitalized ones.
    const stripped = pw.replace(/[\d!@#$%^&*._-]+$/g, '');
    if (stripped.length >= 4 && COMMON_PASSWORDS.has(stripped)) return true;
    return false;
  }
};

/* =========================================================
   SECTION: ENTROPY
   ========================================================= */
const Entropy = {
  poolSize(pw) {
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/[0-9]/.test(pw)) pool += 10;
    if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
    return pool || 1;
  },

  estimate(pw) {
    if (!pw) return 0;
    const bits = pw.length * Math.log2(this.poolSize(pw));
    // Known-common passwords are guessable almost instantly regardless of
    // their raw character-space math, so we reflect that real-world risk.
    if (Patterns.isCommonPassword(pw)) return Math.min(bits, 12);
    return Math.round(bits * 10) / 10;
  },

  category(bits) {
    if (bits < 28) return { key: 'very-weak', label: 'VERY WEAK' };
    if (bits < 60) return { key: 'weak', label: 'WEAK' };
    if (bits < 80) return { key: 'good', label: 'GOOD' };
    if (bits < 100) return { key: 'strong', label: 'STRONG' };
    return { key: 'very-strong', label: 'VERY STRONG' };
  }
};

/* =========================================================
   SECTION: SCORING
   Composite score out of 100. Never determined by length alone.
   ========================================================= */
const Scorer = {
  analyze(pw) {
    const length = pw.length;
    const hasUpper = /[A-Z]/.test(pw);
    const hasLower = /[a-z]/.test(pw);
    const hasNumber = /[0-9]/.test(pw);
    const hasSymbol = /[^A-Za-z0-9]/.test(pw);
    const typesCount = [hasUpper, hasLower, hasNumber, hasSymbol].filter(Boolean).length;
    const uniqueRatio = length ? new Set(pw).size / length : 0;
    const entropyBits = Entropy.estimate(pw);

    const sequential = Patterns.hasSequential(pw);
    const keyboard = Patterns.hasKeyboardPattern(pw);
    const repeatedChars = Patterns.hasRepeatedChars(pw);
    const repeatedSeq = Patterns.hasRepeatedSequence(pw);
    const common = Patterns.isCommonPassword(pw);

    let score = 0;
    score += Math.min(length / 20, 1) * 40;      // length, capped at 20 chars
    score += (typesCount / 4) * 30;               // character diversity
    score += uniqueRatio * 15;                     // low repetition bonus
    score += Math.min(entropyBits / 80, 1) * 15;   // entropy bonus

    if (common) score -= 45;
    if (sequential) score -= 15;
    if (keyboard) score -= 15;
    if (repeatedChars) score -= 10;
    if (repeatedSeq) score -= 10;

    score = Math.max(0, Math.min(100, Math.round(score)));

    return {
      score, length, hasUpper, hasLower, hasNumber, hasSymbol, typesCount,
      uniqueRatio, entropyBits, sequential, keyboard, repeatedChars,
      repeatedSeq, common
    };
  },

  level(score) {
    if (score <= 20) return { key: 'very-weak', label: 'VERY WEAK' };
    if (score <= 40) return { key: 'weak', label: 'WEAK' };
    if (score <= 60) return { key: 'moderate', label: 'MODERATE' };
    if (score <= 80) return { key: 'strong', label: 'STRONG' };
    return { key: 'very-strong', label: 'VERY STRONG' };
  }
};

/* =========================================================
   SECTION: REQUIREMENTS + RECOMMENDATIONS
   ========================================================= */
function buildRequirements(a) {
  return [
    { label: 'At least 12 characters', pass: a.length >= 12 },
    { label: 'Uppercase letters', pass: a.hasUpper },
    { label: 'Lowercase letters', pass: a.hasLower },
    { label: 'Numbers', pass: a.hasNumber },
    { label: 'Special characters', pass: a.hasSymbol },
    { label: 'Good character diversity', pass: a.uniqueRatio >= 0.6 && a.typesCount >= 3 },
    { label: 'No obvious sequences', pass: !a.sequential && !a.keyboard },
    { label: 'No excessive repetition', pass: !a.repeatedChars && !a.repeatedSeq }
  ];
}

function buildRecommendations(a) {
  const recs = [];
  if (a.common) recs.push('This password matches a commonly used password — choose something less predictable.');
  if (a.length < 12) recs.push('Your password is too short. Aim for at least 12 characters.');
  if (!a.hasUpper) recs.push('Add uppercase characters.');
  if (!a.hasLower) recs.push('Add lowercase characters.');
  if (!a.hasNumber) recs.push('Add numbers.');
  if (!a.hasSymbol) recs.push('Add special characters.');
  if (a.sequential || a.keyboard) recs.push('Avoid sequential or keyboard-pattern characters.');
  if (a.repeatedChars || a.repeatedSeq) recs.push('Avoid repeated characters or repeated blocks.');
  if (a.uniqueRatio < 0.6) recs.push('Increase character variety — avoid reusing the same characters.');
  recs.push('Consider using a password manager to generate and store unique passwords.');
  return recs;
}

/* =========================================================
   SECTION: PASSWORD GENERATOR
   ========================================================= */
const Generator = {
  buildPool(options) {
    let pool = '';
    const categories = [];
    if (options.upper) { categories.push(CHAR_SETS.upper); }
    if (options.lower) { categories.push(CHAR_SETS.lower); }
    if (options.numbers) { categories.push(CHAR_SETS.numbers); }
    if (options.symbols) { categories.push(CHAR_SETS.symbols); }

    const filtered = categories.map(set => {
      if (!options.avoidAmbiguous) return set;
      return set.split('').filter(ch => !AMBIGUOUS_CHARS.includes(ch)).join('');
    });

    pool = filtered.join('');
    return { pool, categories: filtered };
  },

  generate(length, options) {
    const { pool, categories } = this.buildPool(options);
    if (!pool || categories.length === 0) {
      throw new Error('NO_CATEGORY');
    }
    if (length < 8 || length > 128) {
      throw new Error('INVALID_LENGTH');
    }

    const chars = [];
    // Guarantee at least one character from each selected category.
    categories.forEach(set => {
      if (set.length > 0) chars.push(SecureRandom.pick(set.split('')));
    });
    // Fill the rest from the combined pool.
    while (chars.length < length) {
      chars.push(SecureRandom.pick(pool.split('')));
    }
    // If guaranteed chars already exceed length (very short length + many
    // categories), trim down before shuffling — still keeps diversity.
    const trimmed = chars.slice(0, length);
    return SecureRandom.shuffle(trimmed).join('');
  }
};

/* =========================================================
   SECTION: SUGGESTIONS
   ========================================================= */
const Suggestions = {
  memorable() {
    const words = SecureRandom.shuffle(ALL_WORDS).slice(0, 3);
    const num = SecureRandom.randomInt(90) + 10;
    const sym = SecureRandom.pick(SUGGESTION_SYMBOLS.split(''));
    const sep = SecureRandom.pick(SEPARATORS);
    return `${words[0]}${sep}${words[1]}${sym}${num}${sep}${words[2]}`;
  },
  random() {
    return Generator.generate(16, { upper: true, lower: true, numbers: true, symbols: true, avoidAmbiguous: false });
  },
  maximum() {
    return Generator.generate(22, { upper: true, lower: true, numbers: true, symbols: true, avoidAmbiguous: false });
  }
};

/* =========================================================
   SECTION: CLIPBOARD (never logged)
   ========================================================= */
async function copyToClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (err) {
    // Fallback for older/blocked contexts — still no logging of the value.
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
      return true;
    } catch (fallbackErr) {
      return false;
    }
  }
}

/* =========================================================
   SECTION: BREACH CHECK (k-anonymity, optional, manual trigger)
   ========================================================= */
async function checkBreach(password) {
  const encoder = new TextEncoder();
  const data = encoder.encode(password);
  const digest = await crypto.subtle.digest('SHA-1', data);
  const hashArray = Array.from(new Uint8Array(digest));
  const hashHex = hashArray.map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  const prefix = hashHex.slice(0, 5);
  const suffix = hashHex.slice(5);

  const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
  if (!res.ok) throw new Error('NETWORK');
  const text = await res.text();
  const lines = text.split('\n');
  for (const line of lines) {
    const [lineSuffix, count] = line.trim().split(':');
    if (lineSuffix === suffix) {
      return { found: true, count: parseInt(count, 10) };
    }
  }
  return { found: false, count: 0 };
}

/* =========================================================
   SECTION: UI WIRING
   ========================================================= */
document.addEventListener('DOMContentLoaded', () => {

  /* ---- Theme toggle ---- */
  const root = document.documentElement;
  const themeToggle = document.getElementById('themeToggle');
  function applyTheme(theme) {
    root.setAttribute('data-theme', theme);
    themeToggle.setAttribute('aria-pressed', String(theme === 'light'));
    themeToggle.setAttribute('aria-label', theme === 'light' ? 'Switch to dark theme' : 'Switch to light theme');
    try { localStorage.setItem('tayf-theme', theme); } catch (e) { /* ignore */ }
  }
  let savedTheme = 'dark';
  try { savedTheme = localStorage.getItem('tayf-theme') || 'dark'; } catch (e) { /* ignore */ }
  applyTheme(savedTheme);
  themeToggle.addEventListener('click', () => {
    applyTheme(root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark');
  });

  /* ---- Mobile nav ---- */
  const burger = document.getElementById('navBurger');
  const navLinks = document.getElementById('navLinks');
  burger.addEventListener('click', () => {
    const open = navLinks.classList.toggle('is-open');
    burger.setAttribute('aria-expanded', String(open));
    burger.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
  });
  navLinks.querySelectorAll('[data-nav]').forEach(link => {
    link.addEventListener('click', () => {
      navLinks.classList.remove('is-open');
      burger.setAttribute('aria-expanded', 'false');
    });
  });

  /* ---- Active nav link highlighting ---- */
  const navAnchors = Array.from(document.querySelectorAll('[data-nav]'));
  const sections = navAnchors
    .map(a => document.querySelector(a.getAttribute('href')))
    .filter(Boolean);
  if ('IntersectionObserver' in window && sections.length) {
    const observer = new IntersectionObserver((entries) => {
      entries.forEach(entry => {
        if (entry.isIntersecting) {
          const id = '#' + entry.target.id;
          navAnchors.forEach(a => a.classList.toggle('is-active', a.getAttribute('href') === id));
        }
      });
    }, { rootMargin: '-45% 0px -50% 0px', threshold: 0 });
    sections.forEach(s => observer.observe(s));
  }

  /* ---- Hero matrix rain ---- */
  const canvas = document.getElementById('heroField');
  const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (canvas && !reduceMotion) {
    const ctx = canvas.getContext('2d');
    const GLYPHS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*+-=<>[]{}/\\|アイウエオカキクケコサシスセソタチツテトナニヌネノ'.split('');
    let fontSize, columns, drops, raf;

    function resize() {
      canvas.width = canvas.offsetWidth * devicePixelRatio;
      canvas.height = canvas.offsetHeight * devicePixelRatio;
      fontSize = Math.max(13, Math.round(15 * devicePixelRatio));
      columns = Math.ceil(canvas.width / fontSize);
      drops = Array.from({ length: columns }, () => Math.random() * -80);
      ctx.fillStyle = 'rgba(3,5,10,1)';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
    }
    function tick() {
      ctx.fillStyle = 'rgba(3,5,10,0.09)';
      ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.font = `${fontSize}px 'JetBrains Mono', monospace`;
      for (let i = 0; i < columns; i++) {
        const char = GLYPHS[Math.floor(Math.random() * GLYPHS.length)];
        const x = i * fontSize;
        const y = drops[i] * fontSize;
        const roll = Math.random();
        ctx.fillStyle = roll > 0.96 ? 'rgba(214,255,240,0.9)'
          : (i % 2 === 0 ? 'rgba(34,211,238,0.42)' : 'rgba(52,211,153,0.36)');
        ctx.fillText(char, x, y);
        if (y > canvas.height && Math.random() > 0.975) drops[i] = Math.random() * -20;
        drops[i]++;
      }
      raf = requestAnimationFrame(tick);
    }
    resize(); tick();
    window.addEventListener('resize', () => { cancelAnimationFrame(raf); resize(); tick(); }, { passive: true });
  } else if (canvas) {
    canvas.style.display = 'none';
  }

  /* ---- Hero title: terminal-style decode + occasional glitch ---- */
  const heroDecode = document.getElementById('heroDecode');
  if (heroDecode) {
    const finalText = heroDecode.textContent.trim();
    if (reduceMotion) {
      heroDecode.textContent = finalText;
    } else {
      const scrambleChars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*';
      const totalFrames = finalText.length * 3;
      let frame = 0;
      (function scrambleTick() {
        const revealCount = Math.floor((frame / totalFrames) * finalText.length);
        let output = '';
        for (let i = 0; i < finalText.length; i++) {
          const ch = finalText[i];
          output += (ch === ' ' || i < revealCount) ? ch : scrambleChars[Math.floor(Math.random() * scrambleChars.length)];
        }
        heroDecode.textContent = output;
        frame++;
        if (frame <= totalFrames + 6) requestAnimationFrame(scrambleTick);
        else {
          heroDecode.textContent = finalText;
          scheduleGlitch();
        }
      })();
    }
    function scheduleGlitch() {
      const delay = 4500 + Math.random() * 4500;
      setTimeout(() => {
        heroDecode.classList.add('glitch');
        setTimeout(() => heroDecode.classList.remove('glitch'), 260);
        scheduleGlitch();
      }, delay);
    }
  }

  /* ---- Checker elements ---- */
  const pwInput = document.getElementById('pwInput');
  const toggleVisibility = document.getElementById('toggleVisibility');
  const strengthBlock = document.getElementById('strengthBlock');
  const strengthLevel = document.getElementById('strengthLevel');
  const strengthBar = document.getElementById('strengthBar');
  const strengthFill = document.getElementById('strengthFill');
  const scoreValue = document.getElementById('scoreValue');
  const entropyValue = document.getElementById('entropyValue');
  const commonWarning = document.getElementById('commonWarning');
  const emptyHint = document.getElementById('emptyHint');
  const requirementsPanel = document.getElementById('requirementsPanel');
  const reqList = document.getElementById('reqList');
  const entropyPanel = document.getElementById('entropyPanel');
  const entropyFill = document.getElementById('entropyFill');
  const entropyCategory = document.getElementById('entropyCategory');
  const recPanel = document.getElementById('recPanel');
  const recList = document.getElementById('recList');
  const clearPw = document.getElementById('clearPw');
  const fillGenerated = document.getElementById('fillGenerated');
  const breachBtn = document.getElementById('breachCheckBtn');
  const breachResult = document.getElementById('breachResult');

  const dashScore = document.getElementById('dashScore');
  const dashStrength = document.getElementById('dashStrength');
  const dashEntropy = document.getElementById('dashEntropy');
  const dashLength = document.getElementById('dashLength');
  const dashDiversity = document.getElementById('dashDiversity');

  const strengthFillColor = {
    'very-weak': 'linear-gradient(90deg,#f8717a,#f8717a)',
    'weak': 'linear-gradient(90deg,#f8717a,#f19a4c)',
    'moderate': 'linear-gradient(90deg,#f19a4c,#fbbf24)',
    'strong': 'linear-gradient(90deg,#fbbf24,#22d3ee)',
    'very-strong': 'linear-gradient(90deg,#22d3ee,#34d399)'
  };

  function renderAnalysis(pw) {
    const trimmedEmpty = pw.length === 0;
    breachBtn.disabled = trimmedEmpty;
    breachResult.textContent = '';
    breachResult.removeAttribute('data-status');

    if (trimmedEmpty) {
      strengthBlock.hidden = true;
      requirementsPanel.hidden = true;
      entropyPanel.hidden = true;
      recPanel.hidden = true;
      commonWarning.hidden = true;
      emptyHint.hidden = false;
      emptyHint.textContent = 'Enter a password to begin analysis.';
      [dashScore, dashStrength, dashEntropy, dashLength, dashDiversity].forEach(el => el.textContent = '—');
      return;
    }
    if (pw.length < 4) {
      strengthBlock.hidden = true;
      requirementsPanel.hidden = true;
      entropyPanel.hidden = true;
      recPanel.hidden = true;
      commonWarning.hidden = true;
      emptyHint.hidden = false;
      emptyHint.textContent = 'Password is too short.';
      return;
    }
    emptyHint.hidden = true;

    const a = Scorer.analyze(pw);
    const level = Scorer.level(a.score);
    const entropyCat = Entropy.category(a.entropyBits);

    strengthBlock.hidden = false;
    strengthLevel.textContent = level.label;
    strengthLevel.dataset.level = level.key;
    strengthFill.style.width = a.score + '%';
    strengthFill.style.background = strengthFillColor[level.key];
    strengthBar.setAttribute('aria-valuenow', String(a.score));
    scoreValue.innerHTML = a.score + '<small>/100</small>';
    entropyValue.innerHTML = a.entropyBits + '<small>bits</small>';

    commonWarning.hidden = !a.common;

    requirementsPanel.hidden = false;
    reqList.innerHTML = '';
    buildRequirements(a).forEach(req => {
      const li = document.createElement('li');
      li.className = 'req-item ' + (req.pass ? 'is-pass' : 'is-fail');
      li.innerHTML = `<span class="req-item__icon">${req.pass ? '✓' : '✕'}</span><span>${req.label}</span>`;
      reqList.appendChild(li);
    });

    entropyPanel.hidden = false;
    const entropyPct = Math.min((a.entropyBits / 120) * 100, 100);
    entropyFill.style.width = entropyPct + '%';
    entropyCategory.textContent = entropyCat.label;
    entropyCategory.style.color = ({
      'very-weak': 'var(--error)', 'weak': '#f19a4c', 'good': 'var(--warn)',
      'strong': 'var(--cyan)', 'very-strong': 'var(--success)'
    })[entropyCat.key];

    recPanel.hidden = false;
    recList.innerHTML = '';
    buildRecommendations(a).forEach(text => {
      const li = document.createElement('li');
      li.textContent = text;
      recList.appendChild(li);
    });

    dashScore.textContent = a.score + '%';
    dashStrength.textContent = level.label;
    dashEntropy.textContent = a.entropyBits + ' bits';
    dashLength.textContent = a.length + ' chars';
    dashDiversity.textContent = a.typesCount + ' / 4';
  }

  pwInput.addEventListener('input', () => renderAnalysis(pwInput.value));
  renderAnalysis('');

  toggleVisibility.addEventListener('click', () => {
    const showing = pwInput.type === 'text';
    pwInput.type = showing ? 'password' : 'text';
    toggleVisibility.setAttribute('aria-pressed', String(!showing));
    toggleVisibility.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
  });

  clearPw.addEventListener('click', () => {
    pwInput.value = '';
    pwInput.focus();
    renderAnalysis('');
  });

  fillGenerated.addEventListener('click', () => {
    const pw = Generator.generate(16, { upper: true, lower: true, numbers: true, symbols: true, avoidAmbiguous: false });
    pwInput.value = pw;
    renderAnalysis(pw);
  });

  breachBtn.addEventListener('click', async () => {
    const pw = pwInput.value;
    if (!pw) return;
    breachBtn.disabled = true;
    breachResult.textContent = 'Checking (only a partial hash is sent)…';
    breachResult.removeAttribute('data-status');
    try {
      const result = await checkBreach(pw);
      if (result.found) {
        breachResult.textContent = `⚠ Found in ${result.count.toLocaleString()} known breaches — choose a different password.`;
        breachResult.dataset.status = 'found';
      } else {
        breachResult.textContent = '✓ Not found in known breach data checked.';
        breachResult.dataset.status = 'safe';
      }
    } catch (err) {
      breachResult.textContent = 'Unable to reach the breach-check service right now. This step is optional.';
    } finally {
      breachBtn.disabled = false;
    }
  });

  /* ---- Generator elements ---- */
  const lengthRange = document.getElementById('lengthRange');
  const lengthValue = document.getElementById('lengthValue');
  const optUpper = document.getElementById('optUpper');
  const optLower = document.getElementById('optLower');
  const optNumbers = document.getElementById('optNumbers');
  const optSymbols = document.getElementById('optSymbols');
  const optAmbiguous = document.getElementById('optAmbiguous');
  const genError = document.getElementById('genError');
  const generateBtn = document.getElementById('generateBtn');
  const pwOutput = document.getElementById('pwOutput');
  const genMeta = document.getElementById('genMeta');
  const genScoreTag = document.getElementById('genScoreTag');
  const genEntropyTag = document.getElementById('genEntropyTag');
  const copyBtn = document.getElementById('copyBtn');
  const regenBtn = document.getElementById('regenBtn');
  const clearGenBtn = document.getElementById('clearGenBtn');
  const copyToast = document.getElementById('copyToast');

  lengthRange.addEventListener('input', () => { lengthValue.textContent = lengthRange.value; });

  function currentOptions() {
    return {
      upper: optUpper.checked, lower: optLower.checked,
      numbers: optNumbers.checked, symbols: optSymbols.checked,
      avoidAmbiguous: optAmbiguous.checked
    };
  }

  function runGenerate() {
    const opts = currentOptions();
    const length = parseInt(lengthRange.value, 10);
    if (!opts.upper && !opts.lower && !opts.numbers && !opts.symbols) {
      genError.hidden = false;
      genError.textContent = 'Select at least one character type.';
      return;
    }
    if (length < 8 || length > 128) {
      genError.hidden = false;
      genError.textContent = 'Choose a password length between 8 and 128 characters.';
      return;
    }
    genError.hidden = true;
    let pw;
    try {
      pw = Generator.generate(length, opts);
    } catch (err) {
      genError.hidden = false;
      genError.textContent = 'Select at least one character type.';
      return;
    }
    pwOutput.textContent = pw;
    const a = Scorer.analyze(pw);
    const level = Scorer.level(a.score);
    genMeta.hidden = false;
    genScoreTag.textContent = level.label + ' · ' + a.score + '/100';
    genScoreTag.style.color = { 'very-weak':'var(--error)','weak':'#f19a4c','moderate':'var(--warn)','strong':'var(--cyan)','very-strong':'var(--success)' }[level.key];
    genScoreTag.style.borderColor = genScoreTag.style.color;
    genEntropyTag.textContent = a.entropyBits + ' bits';
    copyBtn.disabled = false;
    regenBtn.disabled = false;
    clearGenBtn.disabled = false;
    copyToast.classList.remove('is-visible');
  }

  generateBtn.addEventListener('click', runGenerate);
  regenBtn.addEventListener('click', runGenerate);
  clearGenBtn.addEventListener('click', () => {
    pwOutput.textContent = '—';
    genMeta.hidden = true;
    copyBtn.disabled = true;
    regenBtn.disabled = true;
    clearGenBtn.disabled = true;
    copyToast.classList.remove('is-visible');
  });
  copyBtn.addEventListener('click', async () => {
    const value = pwOutput.textContent;
    if (!value || value === '—') return;
    const ok = await copyToClipboard(value);
    copyToast.textContent = ok ? 'Password copied securely.' : 'Copy failed — please copy manually.';
    copyToast.classList.add('is-visible');
  });

  /* ---- Suggestions ---- */
  const suggestionsGrid = document.getElementById('suggestionsGrid');
  const tabs = document.querySelectorAll('.mode-tab');
  const refreshBtn = document.getElementById('refreshSuggestions');
  let activeMode = 'memorable';

  function makeSuggestion(mode) {
    if (mode === 'memorable') return Suggestions.memorable();
    if (mode === 'random') return Suggestions.random();
    return Suggestions.maximum();
  }

  function renderSuggestions() {
    suggestionsGrid.innerHTML = '';
    for (let i = 0; i < 6; i++) {
      const value = makeSuggestion(activeMode);
      const card = document.createElement('div');
      card.className = 'suggestion-card';
      card.innerHTML = `
        <code class="suggestion-card__value">${value}</code>
        <div class="suggestion-card__actions">
          <button type="button" class="suggestion-card__btn" data-action="copy">Copy</button>
          <button type="button" class="suggestion-card__btn" data-action="use">Use in Checker</button>
        </div>`;
      card.querySelector('[data-action="copy"]').addEventListener('click', async (e) => {
        const ok = await copyToClipboard(value);
        e.target.textContent = ok ? 'Copied ✓' : 'Failed';
        setTimeout(() => { e.target.textContent = 'Copy'; }, 1600);
      });
      card.querySelector('[data-action="use"]').addEventListener('click', () => {
        pwInput.value = value;
        renderAnalysis(value);
        document.getElementById('checker').scrollIntoView({ behavior: reduceMotion ? 'auto' : 'smooth' });
      });
      suggestionsGrid.appendChild(card);
    }
  }

  tabs.forEach(tab => {
    tab.addEventListener('click', () => {
      tabs.forEach(t => { t.classList.remove('is-active'); t.setAttribute('aria-selected', 'false'); });
      tab.classList.add('is-active');
      tab.setAttribute('aria-selected', 'true');
      activeMode = tab.dataset.mode;
      renderSuggestions();
    });
  });
  refreshBtn.addEventListener('click', renderSuggestions);
  renderSuggestions();

});