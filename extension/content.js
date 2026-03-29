/**
 * PII Interceptor — Content Script v5
 * Option 2: auto-mask then send immediately, no loop
 *
 * Loop prevention: `isSending` flag is set to true right before
 * we programmatically trigger send. The listeners check this flag
 * first and pass through instantly without scanning.
 */

const API_BASE = "http://127.0.0.1:8000";
let sessionId = null;
let isSending = false;   // TRUE = we triggered send ourselves, skip scan
let isScanning = false;  // TRUE = scan in progress, block extra events
let shadow    = null;
let widgetEl  = null;

const RISK_COLOUR = { 1:"#1D9E75", 2:"#BA7517", 3:"#E24B4A" };
const RISK_LABEL  = { 1:"Low",     2:"Medium",  3:"High"    };

// ── Input helpers ─────────────────────────────────────────────────────────────
function getInput() {
  return (
    document.getElementById("prompt-textarea") ||
    document.querySelector("div[contenteditable='true']") ||
    document.querySelector("textarea")
  );
}

function getText(el) {
  if (!el) return "";
  return el.tagName === "TEXTAREA"
    ? el.value.trim()
    : (el.innerText || el.textContent || "").trim();
}

function replaceText(el, newText) {
  if (!el) return;
  if (el.tagName === "TEXTAREA") {
    Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, "value")
      ?.set?.call(el, newText);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    return;
  }
  // contenteditable (ChatGPT) — use paste event, React handles it
  el.focus();
  const range = document.createRange();
  range.selectNodeContents(el);
  const sel = window.getSelection();
  sel.removeAllRanges();
  sel.addRange(range);
  const dt = new DataTransfer();
  dt.setData("text/plain", newText);
  el.dispatchEvent(new ClipboardEvent("paste", {
    bubbles: true, cancelable: true, clipboardData: dt,
  }));
  // execCommand fallback
  setTimeout(() => {
    if (getText(el) !== newText) {
      el.focus();
      document.execCommand("selectAll", false, null);
      document.execCommand("insertText", false, newText);
    }
  }, 60);
}

function doSend(el) {
  // Set flag BEFORE triggering — listeners will see this and skip scan
  isSending = true;

  const btns = [
    "button[data-testid='send-button']",
    "button[aria-label='Send message']",
    "button[aria-label='Send prompt']",
  ];
  for (const s of btns) {
    const b = document.querySelector(s);
    if (b && !b.disabled) {
      b.click();
      // Reset flag after a tick (enough time for the click to fire)
      setTimeout(() => { isSending = false; }, 500);
      return;
    }
  }
  // Fallback: simulate Enter
  if (el) {
    el.dispatchEvent(new KeyboardEvent("keydown", {
      key:"Enter", code:"Enter", keyCode:13, bubbles:true, cancelable:true
    }));
  }
  setTimeout(() => { isSending = false; }, 500);
}

// ── Session ───────────────────────────────────────────────────────────────────
async function startSession() {
  try {
    const r = await fetch(
      `${API_BASE}/session/start?domain=${encodeURIComponent(location.hostname)}`,
      { method: "POST" }
    );
    sessionId = (await r.json()).session_id;
  } catch { /* offline */ }
}

async function scanRequest(text) {
  const r = await fetch(`${API_BASE}/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text, domain: location.hostname, session_id: sessionId }),
  });
  return r.json();
}

// ── Widget ────────────────────────────────────────────────────────────────────
function buildWidget() {
  if (widgetEl) return;
  widgetEl = document.createElement("div");
  widgetEl.style.cssText =
    "position:fixed;bottom:24px;right:20px;z-index:2147483647;";
  shadow = widgetEl.attachShadow({ mode: "open" });

  shadow.innerHTML = `
<style>
  *{box-sizing:border-box;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;margin:0;padding:0}

  /* pill */
  #idle{
    background:#fff;border:1px solid #e0e0e0;border-radius:20px;
    padding:6px 14px 6px 10px;font-size:12px;color:#888;
    display:flex;align-items:center;gap:7px;
    box-shadow:0 2px 10px rgba(0,0,0,.1);
    transition:all .25s ease;user-select:none;
  }
  #idle.scanning{ border-color:#534AB7;color:#534AB7;box-shadow:0 2px 14px rgba(83,74,183,.25); }
  #idle.clean   { border-color:#1D9E75;color:#1D9E75;box-shadow:0 2px 14px rgba(29,158,117,.2); }
  #idle.danger  { border-color:#E24B4A;color:#E24B4A;box-shadow:0 2px 14px rgba(226,75,74,.25); }
  #idle.sending { border-color:#1D9E75;color:#1D9E75;box-shadow:0 2px 14px rgba(29,158,117,.2); }

  #idot{width:8px;height:8px;border-radius:50%;background:#1D9E75;flex-shrink:0;transition:background .3s;}
  #idle.scanning #idot{background:#534AB7;animation:pulse 0.9s infinite;}
  #idle.clean    #idot{background:#1D9E75;}
  #idle.danger   #idot{background:#E24B4A;animation:blink 0.7s infinite;}
  #idle.sending  #idot{background:#1D9E75;animation:pulse 0.6s infinite;}
  @keyframes pulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.3;transform:scale(.65)}}
  @keyframes blink {0%,100%{opacity:1}50%{opacity:.15}}

  /* panel */
  #panel{
    background:#fff;border:1.5px solid #e8e8e8;border-radius:16px;
    width:310px;display:none;overflow:hidden;
    box-shadow:0 8px 32px rgba(0,0,0,.15);
    animation:pop .18s ease;
    margin-bottom:8px;
  }
  @keyframes pop{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}

  #phead{
    padding:12px 14px 10px;border-bottom:1px solid #f2f2f2;
    display:flex;align-items:center;justify-content:space-between;
  }
  #ptitle{font-weight:700;font-size:13px;color:#1a1a1a;display:flex;align-items:center;gap:7px;}
  #ppulse{width:9px;height:9px;border-radius:50%;background:#E24B4A;animation:blink 1s infinite;flex-shrink:0;}

  /* progress bar strip */
  #pbar{height:3px;background:#f0f0f0;display:none;}
  #pbar.show{display:block;}
  #pbarfill{height:100%;width:0;background:#534AB7;transition:width .4s ease;}

  /* status line */
  #pstatus{
    font-size:11px;padding:7px 14px;
    display:none;align-items:center;gap:6px;
    background:#fafafa;border-bottom:1px solid #f2f2f2;color:#666;
  }
  #pstatus.show{display:flex;}
  #psdot{width:6px;height:6px;border-radius:50%;background:#888;flex-shrink:0;}

  /* entity list */
  #list{padding:6px 14px 4px;}
  .row{display:flex;align-items:center;gap:8px;padding:5px 0;border-bottom:1px solid #f5f5f5;}
  .row:last-child{border:none;}
  .tag{font-family:'Courier New',monospace;font-size:11px;background:#f4f4f4;
       padding:2px 8px;border-radius:4px;color:#333;flex:1;
       overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
  .badge{font-size:10px;font-weight:700;padding:2px 9px;border-radius:10px;
         color:#fff;white-space:nowrap;flex-shrink:0;}

  /* footer note */
  #fnote{font-size:11px;text-align:center;padding:8px 14px 12px;color:#aaa;}
</style>

<div id="panel">
  <div id="phead">
    <div id="ptitle"><span id="ppulse"></span><span id="ptitletext">PII detected</span></div>
  </div>
  <div id="pbar"><div id="pbarfill"></div></div>
  <div id="pstatus"><span id="psdot"></span><span id="pstext"></span></div>
  <div id="list"></div>
  <div id="fnote"></div>
</div>

<div id="idle">
  <span id="idot"></span>
  <span id="itext">PII Guard active</span>
</div>`;

  document.body.appendChild(widgetEl);
}

// ── Widget state ──────────────────────────────────────────────────────────────
function setPill(state, text) {
  const pill = shadow.getElementById("idle");
  const itext = shadow.getElementById("itext");
  pill.className = state === "default" ? "" : state;
  itext.textContent = text;
}

function showPanel(entities) {
  shadow.getElementById("list").innerHTML = entities.map(e =>
    `<div class="row">
       <span class="tag">${e.mask_tag}</span>
       <span class="badge" style="background:${RISK_COLOUR[e.risk_level]||'#888'}">
         ${RISK_LABEL[e.risk_level]} · ${e.entity_type}
       </span>
     </div>`
  ).join("");
  shadow.getElementById("fnote").textContent =
    "Masking PII and sending automatically…";
  setStatus("", false);
  setBar(0, false);
  shadow.getElementById("panel").style.display = "block";
}

function hidePanel() {
  shadow.getElementById("panel").style.display = "none";
}

function setStatus(text, show, color) {
  const el = shadow.getElementById("pstatus");
  shadow.getElementById("pstext").textContent = text;
  shadow.getElementById("psdot").style.background = color || "#888";
  el.className = show ? "show" : "";
}

function setBar(pct, show) {
  shadow.getElementById("pbar").className     = show ? "show" : "";
  shadow.getElementById("pbarfill").style.width = pct + "%";
}

function setFootnote(text, color) {
  const el = shadow.getElementById("fnote");
  el.style.color = color || "#aaa";
  el.textContent = text;
}

// ── Core: intercept → scan → mask → send ────────────────────────────────────
async function handleSubmitAttempt(e) {
  // ── GUARD 1: we triggered this send ourselves — let it through ──
  if (isSending) return;

  // ── GUARD 2: scan already in progress — block extra events ──
  if (isScanning) {
    e.preventDefault();
    e.stopImmediatePropagation();
    return;
  }

  const el   = getInput();
  const text = getText(el);
  if (!text || text.length < 2) return;

  // Block the event NOW
  e.preventDefault();
  e.stopImmediatePropagation();

  isScanning = true;
  setPill("scanning", "Scanning for PII…");

  let result;
  try {
    result = await scanRequest(text);
  } catch {
    // Backend offline — pass through unmodified
    isScanning = false;
    setPill("default", "PII Guard active");
    isSending = true;
    doSend(el);
    return;
  }

  // ── CLEAN: no PII, send immediately ───────────────────────────
  if (!result.pii_detected) {
    setPill("clean", "No PII — sending ✓");
    isScanning = false;
    doSend(el);
    setTimeout(() => setPill("default", "PII Guard active"), 2000);
    return;
  }

  // ── PII FOUND: show panel, mask, then auto-send ───────────────
  const count = result.entities_found.length;
  setPill("danger", `${count} PII item${count > 1 ? "s" : ""} masked`);
  showPanel(result.entities_found);

  // Step 1 — show what was found (500ms)
  setBar(30, true);
  await sleep(500);

  // Step 2 — replace text in the input
  setStatus("Replacing PII with mask tags…", true, "#534AB7");
  setBar(60, true);
  replaceText(el, result.sanitised_text);
  await sleep(300);

  // Step 3 — send
  setStatus("Sending masked text…", true, "#1D9E75");
  setBar(90, true);
  await sleep(300);

  setBar(100, true);
  isScanning = false;

  // Small pause so user can see "sending" before panel disappears
  await sleep(300);

  hidePanel();
  setFootnote("", "");

  // Auto-send with the isSending guard active
  doSend(el);

  // Show "sent" state briefly then reset
  setPill("sending", "Sent — PII masked ✓");
  setTimeout(() => setPill("default", "PII Guard active"), 3000);

  console.log("[PII] masked & sent:", result.entities_found.map(e => e.entity_type));
}

function sleep(ms) {
  return new Promise(res => setTimeout(res, ms));
}

// ── Event listeners (capture phase) ──────────────────────────────────────────
document.addEventListener("keydown", (e) => {
  if (e.key !== "Enter" || e.shiftKey || e.isComposing) return;
  const el = getInput();
  if (!el) return;
  if (el !== document.activeElement && !el.contains(document.activeElement)) return;
  handleSubmitAttempt(e);
}, true);

document.addEventListener("click", (e) => {
  const btns = [
    "button[data-testid='send-button']",
    "button[aria-label='Send message']",
    "button[aria-label='Send prompt']",
  ];
  if (!btns.some(s => e.target.closest(s))) return;
  handleSubmitAttempt(e);
}, true);

// ── Boot ──────────────────────────────────────────────────────────────────────
(async () => {
  await startSession();
  buildWidget();
  console.log("[PII Interceptor] v5 ready on", location.hostname);
})();
