/* Ops Hub v6 — Unified Two-Way Todoist API v1 + Google Sheet Feedback + Anti-Reopen Tombstone Shield */

const STORAGE_CFG_ENC = "herbert_ops_cfg_v5";
const REMEMBER_PIN_KEY = "herbert_ops_remember_pin_v2";
const SESSION_PIN_KEY = "herbert_ops_session_pin_v2";

const PROJECT_INBOX = "6CrfQMjGHFQ46w5R";
const PROJECT_PERSONAL = "6h3qJ39hC34WVHCJ";
const PROJECT_GROWTH = "6h29M2j3J3X68m23";
const PROJECT_OPS = "6h3qHmp37GwG4GJm";
const DEFAULT_SHEET_URL = "https://docs.google.com/spreadsheets/d/1G9GnpkhBNmWUa71IzZ71YeOD3uARgjiTlfjp9kkDMus/edit";

const HABIT_KEYWORDS = [
  "wake up", "quét nhà", "lau nhà", "đọc 1 trang", "áo trắng", "áo xanh",
  "mặc áo thể dục", "bơm bánh xe", "đóng tiền gửi xe", "debit card", "renew gói"
];

let currentPin = "";
let appState = null;
let runtimeCfg = { ghRepo: "", pwaRepo: "", ghToken: "", tdToken: "", sheetUrl: DEFAULT_SHEET_URL };
let isBusy = false;
let filterHoaOnly = true;

(async function purgeLegacyCaches() {
  try {
    if ("caches" in window) {
      const keys = await caches.keys();
      await Promise.all(keys.map((k) => caches.delete(k)));
    }
    if ("serviceWorker" in navigator) {
      const regs = await navigator.serviceWorker.getRegistrations();
      await Promise.all(regs.map((r) => r.unregister()));
    }
  } catch (_) {}
})();

function setLiveStatus(syncing, text) {
  const badge = document.getElementById("live-indicator");
  const ts = document.getElementById("sync-timestamp");
  if (badge) {
    badge.className = syncing ? "live-badge syncing" : "live-badge";
    badge.innerHTML = syncing
      ? `<span class="live-dot" style="background:#38bdf8;box-shadow:0 0 8px #38bdf8"></span> ĐANG ĐỒNG BỘ...`
      : `<span class="live-dot"></span> LIVE 2 CHIỀU`;
  }
  if (ts && text) ts.textContent = text;
}

function showToast(msg, isError = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.background = isError ? "#7f1d1d" : "#065f46";
  el.style.borderColor = isError ? "#ef4444" : "#10b981";
  el.classList.remove("hidden");
  clearTimeout(window._toastTimer);
  window._toastTimer = setTimeout(() => el.classList.add("hidden"), 2800);
}

// --- UTF-8 Base64 & WebCrypto PBKDF2 + AES-256-GCM ---
function b64ToBytes(b64) {
  const clean = String(b64 || "").replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

function utf8ToB64(str) {
  return bytesToB64(new TextEncoder().encode(str));
}

function b64ToUtf8(b64) {
  return new TextDecoder().decode(b64ToBytes(b64));
}

async function deriveAesKey(pin, saltBytes, iterations = 600000) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey("raw", enc.encode(pin), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function decryptEnvelope(envelope, pin) {
  const salt = b64ToBytes(envelope.salt);
  const nonce = b64ToBytes(envelope.nonce);
  const ct = b64ToBytes(envelope.ciphertext);
  const key = await deriveAesKey(pin, salt, envelope.iterations || 600000);
  const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, key, ct);
  return JSON.parse(new TextDecoder().decode(plainBuf));
}

async function encryptLocalObject(obj, pin) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const iterations = 600000;
  const key = await deriveAesKey(pin, salt, iterations);
  const plain = new TextEncoder().encode(JSON.stringify(obj));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, key, plain));
  return {
    v: 1,
    iterations,
    salt: bytesToB64(salt),
    nonce: bytesToB64(nonce),
    ciphertext: bytesToB64(ct)
  };
}

// --- Date helpers ---
function todayTomorrowVN() {
  const now = new Date(Date.now() + 7 * 3600 * 1000);
  const today = now.toISOString().slice(0, 10);
  const tmr = new Date(now.getTime() + 86400 * 1000).toISOString().slice(0, 10);
  return { today, tomorrow: tmr };
}

function addDaysIso(isoDate, days) {
  const [y, m, d] = isoDate.split("-").map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d + days));
  return dt.toISOString().slice(0, 10);
}

function fmtShortDate(iso) {
  if (!iso) return "Không hạn";
  const parts = iso.slice(0, 10).split("-");
  if (parts.length < 3) return iso;
  return `${Number(parts[2])}/${Number(parts[1])}`;
}

function nowTimeStr() {
  const now = new Date();
  return `${String(now.getHours()).padStart(2, "0")}:${String(now.getMinutes()).padStart(2, "0")}:${String(now.getSeconds()).padStart(2, "0")}`;
}

// --- GitHub API helpers ---
async function ghGetJson(repo, path, token) {
  const res = await fetch(`https://api.github.com/repos/${repo}/contents/${path}?t=${Date.now()}`, {
    headers: { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json" },
    cache: "no-store"
  });
  if (!res.ok) return null;
  const meta = await res.json();
  return { sha: meta.sha, data: JSON.parse(b64ToUtf8(meta.content)) };
}

async function ghPutJson(repo, path, obj, message, token) {
  const checkRes = await fetch(`https://api.github.com/repos/${repo}/contents/${path}?t=${Date.now()}`, {
    headers: { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json" },
    cache: "no-store"
  });
  let sha = undefined;
  if (checkRes.ok) {
    const meta = await checkRes.json();
    sha = meta.sha;
  }
  const body = { message, content: utf8ToB64(JSON.stringify(obj, null, 2)) };
  if (sha) body.sha = sha;

  const putRes = await fetch(`https://api.github.com/repos/${repo}/contents/${path}`, {
    method: "PUT",
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/vnd.github+json",
      "Content-Type": "application/json"
    },
    body: JSON.stringify(body)
  });
  if (!putRes.ok) {
    const errTxt = await putRes.text().catch(() => "");
    throw new Error(`GitHub (${putRes.status}): ${errTxt.slice(0, 80)}`);
  }
  return await putRes.json();
}

// --- Live Todoist API v1 Direct Engine ---
function isWorkOrStudyTask(t) {
  const titleLow = (t.content || "").toLowerCase();
  if (HABIT_KEYWORDS.some((k) => titleLow.includes(k))) return false;
  const isRec = Boolean(t.due && t.due.is_recurring);
  const labels = (t.labels || []).map((l) => l.toLowerCase());
  if (isRec && (t.project_id === PROJECT_PERSONAL || t.project_id === PROJECT_GROWTH) && !labels.includes("zalo")) {
    return false;
  }
  if (t.project_id === PROJECT_PERSONAL) return false;
  if (labels.includes("someday")) return false;
  return true;
}

async function tdFetch(path, method = "GET", body = null) {
  if (!runtimeCfg.tdToken) throw new Error("Chưa nạp khóa Todoist Live");
  const opts = {
    method,
    headers: { Authorization: `Bearer ${runtimeCfg.tdToken}` },
    cache: "no-store"
  };
  if (body !== null) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(`https://api.todoist.com/api/v1${path}`, opts);
  if (!res.ok) {
    const t = await res.text().catch(() => "");
    throw new Error(`Todoist HTTP ${res.status}: ${t.slice(0, 80)}`);
  }
  if (res.status === 204) return null;
  return await res.json();
}

async function refreshLiveTodoist() {
  if (!appState || !runtimeCfg.tdToken) return;
  setLiveStatus(true);
  try {
    const data = await tdFetch("/tasks?limit=200");
    const tasks = data.results || [];

    const { today, tomorrow } = todayTomorrowVN();
    const numToPri = { 4: "p1", 3: "p2", 2: "p3", 1: "p4" };
    const priRank = { p1: 1, p2: 2, p3: 3, p4: 4 };

    const inboxItems = [];
    const workOpen = [];

    for (const t of tasks) {
      if (t.project_id === PROJECT_INBOX) {
        inboxItems.push({ todoist_id: t.id, title: t.content, added_at: t.added_at });
        continue;
      }
      if (!isWorkOrStudyTask(t)) continue;
      const labels = (t.labels || []).map((l) => l.toLowerCase());
      const isWaiting = labels.includes("waiting");

      const pri = numToPri[t.priority] || "p4";
      const due = t.due && t.due.date ? String(t.due.date).slice(0, 10) : null;
      let ageDays = 0;
      if (t.added_at) {
        ageDays = Math.max(0, Math.floor((Date.now() - Date.parse(t.added_at)) / 86400000));
      }
      workOpen.push({
        id: t.id,
        todoist_id: t.id,
        title: t.content,
        priority: pri,
        due,
        labels: t.labels || [],
        is_waiting: isWaiting,
        age_days: ageDays
      });
    }

    workOpen.sort((a, b) => {
      const pa = priRank[a.priority] || 4;
      const pb = priRank[b.priority] || 4;
      if (pa !== pb) return pa - pb;
      return (a.due || "9999-12-31").localeCompare(b.due || "9999-12-31");
    });

    const activeNonWaiting = workOpen.filter((t) => !t.is_waiting);
    const p1Work = activeNonWaiting.filter((t) => t.priority === "p1");
    const dueUrgent = activeNonWaiting.filter((t) => t.due && t.due <= tomorrow);
    const upcomingWeek = activeNonWaiting.filter((t) => !t.due || t.due > tomorrow);
    const stales = activeNonWaiting.filter((t) => t.age_days >= 14);

    appState.evening_brief.today = today;
    appState.evening_brief.tomorrow = tomorrow;
    appState.evening_brief.p1_work_tasks = p1Work;
    appState.evening_brief.candidates_for_tomorrow_mit = dueUrgent;
    appState.evening_brief.upcoming_work_tasks = upcomingWeek;
    appState.evening_brief.inbox_items = inboxItems;
    appState.evening_brief.stale_or_rescheduled_tasks = stales.slice(0, 8);
    appState.evening_brief.guardrail_alerts = {
      ...appState.evening_brief.guardrail_alerts,
      p1_overload: p1Work.length > 3,
      p1_count: p1Work.length,
      due_pileup_overload: dueUrgent.length > 5,
      due_through_tomorrow_count: dueUrgent.length,
      inbox_nonzero: inboxItems.length > 0,
      stale_count: stales.length
    };
    setLiveStatus(false, `Đồng bộ lúc ${nowTimeStr()}`);
    renderDashboard();
  } catch (err) {
    setLiveStatus(false, `Lỗi kết nối: ${err.message}`);
  }
}

async function saveEncryptedStateBackground(actionLog = null) {
  if (!runtimeCfg.ghRepo || !runtimeCfg.ghToken || !currentPin) return;
  try {
    if (actionLog) {
      const encAct = await encryptLocalObject(actionLog, currentPin);
      await ghPutJson(
        runtimeCfg.ghRepo,
        `inbox/actions_${Date.now()}.json`,
        encAct,
        "Live mobile 2-way update",
        runtimeCfg.ghToken
      );
    }
    appState.generated_at_iso = new Date().toISOString();
    const env = await encryptLocalObject(appState, currentPin);
    await ghPutJson(runtimeCfg.ghRepo, "web/data/encrypted_state.json", env, "Live state sync", runtimeCfg.ghToken);
    if (runtimeCfg.pwaRepo) {
      await ghPutJson(runtimeCfg.pwaRepo, "data/encrypted_state.json", env, "Live state sync", runtimeCfg.ghToken);
    }
  } catch (_) {}
}

async function loadStateWithPin(pin) {
  const saved = localStorage.getItem(STORAGE_CFG_ENC);
  if (saved) {
    try {
      const localCfg = await decryptEnvelope(JSON.parse(saved), pin);
      runtimeCfg = { ...runtimeCfg, ...localCfg };
    } catch (_) {}
  }

  let envelope = null;
  const resStatic = await fetch(`./data/encrypted_state.json?t=${Date.now()}`, { cache: "no-store" });
  if (resStatic.ok) envelope = await resStatic.json();

  if (!envelope && runtimeCfg.ghRepo && runtimeCfg.ghToken) {
    const remote = await ghGetJson(runtimeCfg.ghRepo, "web/data/encrypted_state.json", runtimeCfg.ghToken);
    if (remote && remote.data) envelope = remote.data;
  }
  if (!envelope) throw new Error("Không tải được gói dữ liệu mã hóa.");

  let state;
  try {
    state = await decryptEnvelope(envelope, pin);
  } catch (_) {
    throw new Error("Mã mở khóa không đúng. Bấm 👁 để kiểm tra ký tự.");
  }

  if (state.sync_bridge) {
    runtimeCfg = {
      ghRepo: state.sync_bridge.ghRepo || runtimeCfg.ghRepo || "",
      pwaRepo: state.sync_bridge.pwaRepo || runtimeCfg.pwaRepo || "",
      ghToken: state.sync_bridge.ghToken || runtimeCfg.ghToken || "",
      tdToken: state.sync_bridge.tdToken || runtimeCfg.tdToken || "",
      sheetUrl: state.sync_bridge.sheetUrl || state.sheet_url || DEFAULT_SHEET_URL
    };
    if (runtimeCfg.ghRepo && runtimeCfg.ghToken) {
      try {
        const fresher = await ghGetJson(runtimeCfg.ghRepo, "web/data/encrypted_state.json", runtimeCfg.ghToken);
        if (fresher && fresher.data) {
          const fresherState = await decryptEnvelope(fresher.data, pin);
          if ((fresherState.generated_at_iso || "") > (state.generated_at_iso || "")) {
            state = fresherState;
            if (fresherState.sync_bridge && fresherState.sync_bridge.tdToken) {
              runtimeCfg.tdToken = fresherState.sync_bridge.tdToken;
            }
          }
        }
      } catch (_) {}
    }
    const encCfg = await encryptLocalObject(runtimeCfg, pin);
    localStorage.setItem(STORAGE_CFG_ENC, JSON.stringify(encCfg));
  }

  appState = state;
  const sUrl = runtimeCfg.sheetUrl || DEFAULT_SHEET_URL;
  const btnTopSheet = document.getElementById("btn-open-sheet");
  const btnBanSheet = document.getElementById("btn-sheet-banner");
  if (btnTopSheet) btnTopSheet.href = sUrl;
  if (btnBanSheet) btnBanSheet.href = sUrl;

  await refreshLiveTodoist();
  return appState;
}

// --- Render Dashboard ---
function renderTaskCard(task, tomorrow, plus1, plus2) {
  const isP1 = task.priority === "p1";
  const div = document.createElement("div");
  div.className = "task-card" + (isP1 ? " mit-selected" : "");
  div.innerHTML = `
    <div class="card-top">
      <p class="card-title">${escapeHtml(task.title)}</p>
    </div>
    <div class="badges-row">
      <span class="pill ${task.priority}">${task.priority.toUpperCase()}</span>
      <span class="pill">Hạn: ${fmtShortDate(task.due)}</span>
    </div>
    <div class="chip-actions">
      <button class="chip ${isP1 ? "active-mit" : ""}" data-live="toggle-mit" data-id="${task.id}" data-pri="${task.priority}">
        ${isP1 ? "★ Đang là MIT P1" : "☆ Đặt MIT P1"}
      </button>
      <button class="chip" data-live="move" data-id="${task.id}" data-date="${tomorrow}">
        Hạn ${fmtShortDate(tomorrow)}
      </button>
      <button class="chip" data-live="move" data-id="${task.id}" data-date="${plus1}">
        Dời ${fmtShortDate(plus1)}
      </button>
      <button class="chip" data-live="move" data-id="${task.id}" data-date="${plus2}">
        Dời ${fmtShortDate(plus2)}
      </button>
      <button class="chip" data-live="waiting" data-id="${task.id}">
        @waiting
      </button>
      <button class="chip chip-done" data-live="done" data-id="${task.id}" data-title="${escapeAttr(task.title)}">
        ✓ Hoàn thành
      </button>
      <button class="chip chip-mute" data-live="mute" data-id="${task.id}" data-title="${escapeAttr(task.title)}">
        🚫 Bỏ qua · Chặn lặp
      </button>
    </div>
  `;
  return div;
}

function renderDashboard() {
  if (!appState) return;
  const eb = appState.evening_brief;

  const p1Count = (eb.p1_work_tasks || []).length;
  const pillMit = document.getElementById("pill-mit");
  document.getElementById("val-mit").textContent = `${p1Count} / 3`;
  pillMit.className = "metric-pill " + (p1Count >= 1 && p1Count <= 3 ? "ok" : p1Count > 3 ? "danger" : "warn");

  const pileCount = eb.guardrail_alerts.due_through_tomorrow_count || 0;
  document.getElementById("val-pileup").textContent = String(pileCount);
  document.getElementById("pill-pileup").className = "metric-pill " + (pileCount > 5 ? "danger" : "ok");

  const zaloCount = (eb.zalo_confirm_pending || []).length;
  document.getElementById("val-zalo").textContent = String(zaloCount);
  document.getElementById("badge-zalo").textContent = String(zaloCount);
  document.getElementById("pill-zalo").className = "metric-pill " + (zaloCount > 0 ? "warn" : "ok");

  const allOpenFb = eb.open_feedback || [];
  const hoaFbCount = allOpenFb.filter((f) => f.owner_area === "HÒA").length;
  document.getElementById("val-feedback").textContent = `${hoaFbCount} / ${allOpenFb.length}`;
  document.getElementById("badge-fb").textContent = String(filterHoaOnly ? hoaFbCount : allOpenFb.length);
  document.getElementById("pill-feedback").className = "metric-pill " + (hoaFbCount > 0 ? "warn" : "ok");

  const inboxCount = (eb.inbox_items || []).length;
  const valInboxEl = document.getElementById("val-inbox");
  if (valInboxEl) valInboxEl.textContent = String(inboxCount);

  const webCount = (eb.web_sync_pending || []).length;
  document.getElementById("badge-web").textContent = String(webCount);

  const tomorrow = eb.tomorrow;
  const plus1 = addDaysIso(tomorrow, 1);
  const plus2 = addDaysIso(tomorrow, 2);

  // Urgent due <= tomorrow
  const candidates = eb.candidates_for_tomorrow_mit || [];
  document.getElementById("count-candidates").textContent = `${candidates.length} việc`;
  const mitContainer = document.getElementById("mit-list");
  mitContainer.innerHTML = "";
  if (candidates.length === 0) {
    mitContainer.innerHTML = `<div class="task-card"><p class="helper-note">Không còn việc dồn hạn hôm nay/ngày mai!</p></div>`;
  } else {
    candidates.forEach((t) => mitContainer.appendChild(renderTaskCard(t, tomorrow, plus1, plus2)));
  }

  // Upcoming work tasks (> tomorrow)
  const upcoming = eb.upcoming_work_tasks || [];
  document.getElementById("count-upcoming").textContent = `${upcoming.length} việc`;
  const upContainer = document.getElementById("upcoming-list");
  upContainer.innerHTML = "";
  upcoming.slice(0, 22).forEach((t) => upContainer.appendChild(renderTaskCard(t, tomorrow, plus1, plus2)));

  // Inbox block
  const inboxSec = document.getElementById("inbox-section");
  const inboxList = document.getElementById("inbox-list");
  inboxList.innerHTML = "";
  if (inboxCount > 0) {
    inboxSec.classList.remove("hidden");
    eb.inbox_items.forEach((it) => {
      const div = document.createElement("div");
      div.className = "task-card";
      div.innerHTML = `
        <p class="card-title">${escapeHtml(it.title)}</p>
        <div class="badges-row"><span class="pill">Inbox</span></div>
        <div class="chip-actions">
          <button class="chip" data-live="move" data-id="${it.todoist_id}" data-date="${tomorrow}">Lên lịch ${fmtShortDate(tomorrow)}</button>
          <button class="chip" data-live="move" data-id="${it.todoist_id}" data-date="${plus1}">Lên lịch ${fmtShortDate(plus1)}</button>
          <button class="chip chip-done" data-live="done" data-id="${it.todoist_id}" data-title="${escapeAttr(it.title)}">✓ Hoàn thành</button>
          <button class="chip chip-mute" data-live="mute" data-id="${it.todoist_id}" data-title="${escapeAttr(it.title)}">🚫 Bỏ qua</button>
        </div>
      `;
      inboxList.appendChild(div);
    });
  } else {
    inboxSec.classList.add("hidden");
  }

  // Stale block
  const staleSec = document.getElementById("stale-section");
  const staleList = document.getElementById("stale-list");
  staleList.innerHTML = "";
  const stales = eb.stale_or_rescheduled_tasks || [];
  if (stales.length > 0) {
    staleSec.classList.remove("hidden");
    stales.forEach((st) => {
      const div = document.createElement("div");
      div.className = "task-card";
      div.innerHTML = `
        <p class="card-title">${escapeHtml(st.title)}</p>
        <div class="badges-row">
          <span class="pill ${st.priority}">${st.priority.toUpperCase()}</span>
          <span class="pill">Ngâm ${st.age_days} ngày</span>
        </div>
        <div class="chip-actions">
          <button class="chip" data-live="waiting" data-id="${st.todoist_id}">Giao Học vụ (@waiting &amp; hạ P2)</button>
          <button class="chip chip-done" data-live="done" data-id="${st.todoist_id}" data-title="${escapeAttr(st.title)}">✓ Đóng hoàn thành</button>
          <button class="chip chip-mute" data-live="mute" data-id="${st.todoist_id}" data-title="${escapeAttr(st.title)}">🚫 Chặn mở lại</button>
        </div>
      `;
      staleList.appendChild(div);
    });
  } else {
    staleSec.classList.add("hidden");
  }

  // Zalo [?] Confirm cards
  const zaloList = document.getElementById("zalo-confirm-list");
  zaloList.innerHTML = "";
  if (zaloCount === 0) {
    zaloList.innerHTML = `<div class="task-card"><p class="helper-note">Không còn mục [?] nào đang chờ xác nhận từ Zalo.</p></div>`;
  } else {
    eb.zalo_confirm_pending.forEach((zc) => {
      const div = document.createElement("div");
      div.className = "task-card";
      div.innerHTML = `
        <div class="badges-row">
          ${zc.school_name ? `<span class="pill school">${escapeHtml(zc.school_name)}</span>` : `<span class="pill">Zalo Giáo vụ</span>`}
        </div>
        <p class="card-title" style="margin-bottom:10px">${escapeHtml(zc.content)}</p>
        <div class="chip-actions">
          <button class="chip active-mit" data-zalo-live="create_task" data-zid="${zc.id}" data-text="${escapeAttr(zc.content)}">+ Tạo Task Todoist Live</button>
          <button class="chip chip-done" data-zalo-live="done" data-zid="${zc.id}">✓ Đã xử lý</button>
          <button class="chip chip-mute" data-zalo-live="skip" data-zid="${zc.id}">🚫 Bỏ qua · Chặn hỏi lại</button>
        </div>
      `;
      zaloList.appendChild(div);
    });
  }

  // Web AVS Sync Ledger
  const webList = document.getElementById("web-ledger-list");
  webList.innerHTML = "";
  if (webCount === 0) {
    webList.innerHTML = `<div class="task-card"><p class="helper-note">Tất cả mục Bonus / TKB đã được đối soát lên Web AVS!</p></div>`;
  } else {
    eb.web_sync_pending.forEach((wl) => {
      const div = document.createElement("div");
      div.className = "task-card";
      div.innerHTML = `
        <div class="badges-row">
          <span class="pill">${escapeHtml(wl.action_type)}</span>
          ${wl.school_name ? `<span class="pill school">${escapeHtml(wl.school_name)}</span>` : ""}
          <span class="pill">${fmtShortDate(wl.event_date)}</span>
        </div>
        <p class="card-title" style="margin-bottom:10px">${escapeHtml(wl.summary)}</p>
        <div class="chip-actions">
          <button class="chip chip-done" data-web-live="${wl.id}">✓ Xác nhận đã lên Web AVS</button>
        </div>
      `;
      webList.appendChild(div);
    });
  }

  // Tab 4: Google Sheet Feedback Tracker & Anti-Reopen Tombstones
  const fbList = document.getElementById("feedback-list");
  const visibleFb = filterHoaOnly ? allOpenFb.filter((f) => f.owner_area === "HÒA") : allOpenFb;
  document.getElementById("count-feedback").textContent = `${visibleFb.length} mục`;
  fbList.innerHTML = "";
  if (visibleFb.length === 0) {
    fbList.innerHTML = `<div class="task-card"><p class="helper-note">${filterHoaOnly ? "Không còn Feedback mở nào thuộc 25 trường khu Hòa!" : "Tất cả Feedback trên Sheet đã hoàn thành!"}</p></div>`;
  } else {
    visibleFb.forEach((fb) => {
      const div = document.createElement("div");
      div.className = "task-card";
      const priCls = fb.priority === "Cao" ? "p1" : fb.priority === "TB" ? "p2" : "p3";
      div.innerHTML = `
        <div class="badges-row">
          <span class="pill">${escapeHtml(fb.fb_id)}</span>
          <span class="pill school">${escapeHtml(fb.owner_area)} · ${escapeHtml(fb.school_name)}</span>
          <span class="pill ${priCls}">${escapeHtml(fb.priority)}</span>
          ${fb.received_date ? `<span class="pill">${fmtShortDate(fb.received_date)}</span>` : ""}
        </div>
        <p class="card-title" style="margin-bottom:6px">${escapeHtml(fb.content)}</p>
        ${fb.action_required ? `<p class="helper-note" style="margin-bottom:8px">→ ${escapeHtml(fb.action_required)}</p>` : ""}
        <div class="chip-actions">
          <button class="chip chip-done" data-fb-live="Hoàn thành" data-fbid="${escapeAttr(fb.fb_id)}" data-tid="${escapeAttr(fb.todoist_id || "")}">
            ✓ Hoàn thành (Đóng Sheet &amp; Todoist)
          </button>
          <button class="chip chip-mute" data-fb-live="Huỷ" data-fbid="${escapeAttr(fb.fb_id)}" data-tid="${escapeAttr(fb.todoist_id || "")}">
            🚫 Không cần · Huỷ
          </button>
        </div>
      `;
      fbList.appendChild(div);
    });
  }

  const tombs = eb.recent_tombstones || [];
  document.getElementById("count-tombstones").textContent = `${tombs.length} chủ đề`;
  const tombList = document.getElementById("tombstone-list");
  tombList.innerHTML = "";
  tombs.slice(0, 20).forEach((tb) => {
    const isPerm = ["MUTED_PWA", "MUTED_SHEET", "DELETED_TODOIST"].includes(tb.reason);
    const div = document.createElement("div");
    div.className = "task-card actioned";
    div.innerHTML = `
      <div class="badges-row">
        <span class="pill ${isPerm ? "p1" : "p3"}">${isPerm ? "🚫 CHẶN VĨNH VIỄN" : "🛡️ ĐÃ ĐÓNG (KHÓA 30 NGÀY)"}</span>
        ${tb.owner_area ? `<span class="pill">${escapeHtml(tb.owner_area)}</span>` : ""}
        <span class="pill">${escapeHtml((tb.closed_at_iso || "").slice(0, 16).replace("T", " "))}</span>
      </div>
      <p class="card-title">${escapeHtml(tb.title)}</p>
    `;
    tombList.appendChild(div);
  });
}

function escapeHtml(s) {
  return String(s || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function escapeAttr(s) {
  return escapeHtml(s).replace(/"/g, "&quot;");
}

// --- INSTANT LIVE ACTION HANDLERS ---
document.addEventListener("click", async (e) => {
  const tabBtn = e.target.closest(".tab-btn");
  if (tabBtn) {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
    tabBtn.classList.add("active");
    document.getElementById(tabBtn.dataset.tab).classList.remove("hidden");
    return;
  }

  if (e.target.id === "btn-filter-hoa") {
    filterHoaOnly = !filterHoaOnly;
    e.target.textContent = filterHoaOnly ? "Đang lọc: Khu Hòa" : "Đang lọc: Tất cả khu";
    renderDashboard();
    return;
  }

  const chip = e.target.closest(".chip");
  if (!chip || isBusy) return;

  // 1. Live Todoist Task Actions (including Mute/Tombstone!)
  if (chip.dataset.live) {
    const act = chip.dataset.live;
    const id = chip.dataset.id;
    const ttl = chip.dataset.title || "";
    isBusy = true;
    chip.disabled = true;
    setLiveStatus(true);
    try {
      if (act === "toggle-mit") {
        const curP1Count = (appState.evening_brief.p1_work_tasks || []).length;
        const currentlyP1 = chip.dataset.pri === "p1";
        if (!currentlyP1 && curP1Count >= 3) {
          showToast("Luật Eisenhower: Đã đủ 3 việc MIT (P1)! Hãy hạ 1 việc trước.", true);
          setLiveStatus(false);
          isBusy = false;
          chip.disabled = false;
          return;
        }
        await tdFetch(`/tasks/${id}`, "POST", {
          priority: currentlyP1 ? 3 : 4,
          due_date: appState.evening_brief.tomorrow
        });
        showToast(currentlyP1 ? "Đã hạ xuống P2 trên Todoist!" : "★ Đã đặt làm MIT P1 trên Todoist!");
      } else if (act === "move") {
        await tdFetch(`/tasks/${id}`, "POST", {
          due_date: chip.dataset.date,
          priority: 3
        });
        showToast(`Đã dời sang ${fmtShortDate(chip.dataset.date)} trên Todoist!`);
      } else if (act === "waiting") {
        await tdFetch(`/tasks/${id}`, "POST", {
          priority: 3,
          labels: ["waiting", "zalo"]
        });
        showToast("Đã gắn @waiting trên Todoist!");
      } else if (act === "done") {
        await tdFetch(`/tasks/${id}/close`, "POST");
        appState.evening_brief.recent_tombstones = [
          { todoist_id: id, title: ttl, reason: "DONE_TODOIST", closed_at_iso: new Date(Date.now() + 7 * 3600000).toISOString() },
          ...(appState.evening_brief.recent_tombstones || [])
        ];
        showToast("✓ Đã hoàn thành & đưa vào khóa chống lặp 30 ngày!");
      } else if (act === "mute") {
        await tdFetch(`/tasks/${id}/close`, "POST");
        appState.evening_brief.recent_tombstones = [
          { todoist_id: id, title: ttl, reason: "MUTED_PWA", closed_at_iso: new Date(Date.now() + 7 * 3600000).toISOString() },
          ...(appState.evening_brief.recent_tombstones || [])
        ];
        saveEncryptedStateBackground({
          submitted_at: new Date().toISOString(),
          muted_tasks: [{ id, title: ttl }],
          zalo_resolved: {},
          web_synced_ids: []
        });
        showToast("🚫 Đã đóng & CHẶN VĨNH VIỄN không mở lại ở các phiên quét sau!");
      }
      await refreshLiveTodoist();
    } catch (err) {
      showToast(`Lỗi Live: ${err.message}`, true);
      setLiveStatus(false);
    } finally {
      isBusy = false;
      chip.disabled = false;
    }
    return;
  }

  // 2. Live Zalo [?] Actions
  if (chip.dataset.zaloLive) {
    const zid = Number(chip.dataset.zid);
    const act = chip.dataset.zaloLive;
    isBusy = true;
    setLiveStatus(true);
    try {
      if (act === "create_task") {
        const cleanTitle = (chip.dataset.text || "").replace(/^\[?\?\]?\s*/, "").slice(0, 180);
        await tdFetch("/tasks", "POST", {
          content: cleanTitle,
          project_id: PROJECT_OPS,
          priority: 3,
          due_date: appState.evening_brief.tomorrow,
          labels: ["zalo"]
        });
      }
      appState.evening_brief.zalo_confirm_pending = (appState.evening_brief.zalo_confirm_pending || []).filter(
        (z) => z.id !== zid
      );
      renderDashboard();
      await refreshLiveTodoist();
      saveEncryptedStateBackground({
        submitted_at: new Date().toISOString(),
        zalo_resolved: { [zid]: { action: act } },
        web_synced_ids: []
      });
      showToast(act === "create_task" ? "✓ Đã tạo Task trên Todoist & đóng mục [?]!" : "✓ Đã xử lý & chặn hỏi lại mục [?]!");
    } catch (err) {
      showToast(`Lỗi: ${err.message}`, true);
    } finally {
      isBusy = false;
      setLiveStatus(false);
    }
    return;
  }

  // 3. Live Web AVS Sync Ledger
  if (chip.dataset.webLive) {
    const wid = Number(chip.dataset.webLive);
    appState.evening_brief.web_sync_pending = (appState.evening_brief.web_sync_pending || []).filter(
      (w) => w.id !== wid
    );
    renderDashboard();
    saveEncryptedStateBackground({
      submitted_at: new Date().toISOString(),
      zalo_resolved: {},
      web_synced_ids: [wid]
    });
    showToast("✓ Đã ghi nhận đồng bộ Web AVS!");
    return;
  }

  // 4. Live Google Sheet Feedback Actions
  if (chip.dataset.fbLive) {
    const fbid = chip.dataset.fbid;
    const newStatus = chip.dataset.fbLive;
    const tid = chip.dataset.tid;
    isBusy = true;
    setLiveStatus(true);
    try {
      if (tid) {
        await tdFetch(`/tasks/${tid}/close`, "POST").catch(() => {});
      }
      appState.evening_brief.open_feedback = (appState.evening_brief.open_feedback || []).filter(
        (f) => f.fb_id !== fbid
      );
      renderDashboard();
      await refreshLiveTodoist();
      saveEncryptedStateBackground({
        submitted_at: new Date().toISOString(),
        feedback_resolved: { [fbid]: { status: newStatus, todoist_id: tid } },
        zalo_resolved: {},
        web_synced_ids: []
      });
      showToast(`✓ Đã chuyển ${fbid} sang "${newStatus}" (đồng bộ 2 chiều Sheet & Todoist)!`);
    } catch (err) {
      showToast(`Lỗi: ${err.message}`, true);
    } finally {
      isBusy = false;
      setLiveStatus(false);
    }
  }
});

// Bulk Live Spread
document.getElementById("btn-auto-spread").addEventListener("click", async () => {
  if (!appState || isBusy) return;
  const eb = appState.evening_brief;
  const nonMit = (eb.candidates_for_tomorrow_mit || []).filter((t) => t.priority !== "p1");
  if (nonMit.length === 0) {
    showToast("Không có việc P2/P3 nào dồn hạn cần rải!");
    return;
  }
  isBusy = true;
  setLiveStatus(true);
  try {
    await Promise.all(
      nonMit.map((t, idx) => {
        const targetDate = addDaysIso(eb.tomorrow, (idx % 3) + 1);
        return tdFetch(`/tasks/${t.id}`, "POST", { due_date: targetDate, priority: 3 });
      })
    );
    await refreshLiveTodoist();
    showToast(`⚡ Đã rải Live ${nonMit.length} việc sang 3 ngày kế tiếp trên Todoist!`);
  } catch (err) {
    showToast(`Lỗi rải lịch: ${err.message}`, true);
    setLiveStatus(false);
  } finally {
    isBusy = false;
  }
});

// Instant Live Quick Add
document.getElementById("quick-add-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const titleEl = document.getElementById("quick-task-title");
  const priEl = document.getElementById("quick-task-pri");
  const dueEl = document.getElementById("quick-task-due");
  const title = titleEl.value.trim();
  if (!title || isBusy) return;
  const priMap = { p1: 4, p2: 3, p3: 2, p4: 1 };
  isBusy = true;
  setLiveStatus(true);
  try {
    await tdFetch("/tasks", "POST", {
      content: title,
      project_id: PROJECT_OPS,
      priority: priMap[priEl.value] || 3,
      due_date: dueEl.value || appState.evening_brief.tomorrow,
      labels: ["zalo"]
    });
    titleEl.value = "";
    await refreshLiveTodoist();
    showToast("✓ Đã tạo công việc mới trực tiếp trên Todoist!");
  } catch (err) {
    showToast(`Lỗi tạo task: ${err.message}`, true);
    setLiveStatus(false);
  } finally {
    isBusy = false;
  }
});

document.getElementById("btn-toggle-pin").addEventListener("click", () => {
  const inp = document.getElementById("pin-input");
  inp.type = inp.type === "password" ? "text" : "password";
});

document.getElementById("unlock-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pin = document.getElementById("pin-input").value.trim();
  const remember = document.getElementById("remember-device").checked;
  const errEl = document.getElementById("lock-error");
  const submitBtn = e.target.querySelector("button[type='submit']");
  errEl.classList.add("hidden");
  submitBtn.disabled = true;
  submitBtn.textContent = "Đang kết nối Live Todoist...";
  try {
    await loadStateWithPin(pin);
    currentPin = pin;
    sessionStorage.setItem(SESSION_PIN_KEY, pin);
    if (remember) {
      localStorage.setItem(REMEMBER_PIN_KEY, utf8ToB64(pin));
    } else {
      localStorage.removeItem(REMEMBER_PIN_KEY);
    }
    document.getElementById("lock-screen").classList.add("hidden");
    document.getElementById("app-shell").classList.remove("hidden");
    document.getElementById("quick-task-due").value = appState.evening_brief.tomorrow;
    renderDashboard();
  } catch (err) {
    errEl.textContent = err.message || "Không thể mở khóa.";
    errEl.classList.remove("hidden");
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = "Kết nối Live ngay";
  }
});

document.getElementById("btn-refresh").addEventListener("click", async () => {
  if (!currentPin) return;
  await refreshLiveTodoist();
  showToast("✓ Đã đồng bộ Live với Todoist!");
});

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "visible" && currentPin && appState) {
    refreshLiveTodoist();
  }
});

document.getElementById("btn-settings").addEventListener("click", () => {
  document.getElementById("cfg-gh-repo").value = runtimeCfg.ghRepo || "";
  document.getElementById("cfg-gh-token").value = runtimeCfg.ghToken || "";
  document.getElementById("cfg-td-token").value = runtimeCfg.tdToken || "";
  document.getElementById("conn-status-text").textContent =
    runtimeCfg.tdToken ? "🟢 Đã kết nối trực tiếp Todoist API v1 + Google Sheet + GitHub Private" : "🟡 Chưa có khóa Todoist API";
  document.getElementById("settings-modal").classList.remove("hidden");
});

document.getElementById("btn-close-settings").addEventListener("click", () => {
  document.getElementById("settings-modal").classList.add("hidden");
});

document.getElementById("btn-force-reload").addEventListener("click", async () => {
  if ("caches" in window) {
    const keys = await caches.keys();
    await Promise.all(keys.map((k) => caches.delete(k)));
  }
  if ("serviceWorker" in navigator) {
    const regs = await navigator.serviceWorker.getRegistrations();
    await Promise.all(regs.map((r) => r.unregister()));
  }
  location.href = location.pathname + "?live=" + Date.now();
});

document.getElementById("btn-save-settings").addEventListener("click", async () => {
  runtimeCfg = {
    ...runtimeCfg,
    ghRepo: document.getElementById("cfg-gh-repo").value.trim(),
    ghToken: document.getElementById("cfg-gh-token").value.trim(),
    tdToken: document.getElementById("cfg-td-token").value.trim()
  };
  if (currentPin) {
    const encCfg = await encryptLocalObject(runtimeCfg, currentPin);
    localStorage.setItem(STORAGE_CFG_ENC, JSON.stringify(encCfg));
  }
  document.getElementById("settings-modal").classList.add("hidden");
  await refreshLiveTodoist();
  showToast("Đã lưu & kết nối Live!");
});

document.getElementById("btn-lock-now").addEventListener("click", () => {
  sessionStorage.removeItem(SESSION_PIN_KEY);
  localStorage.removeItem(REMEMBER_PIN_KEY);
  currentPin = "";
  appState = null;
  document.getElementById("pin-input").value = "";
  document.getElementById("settings-modal").classList.add("hidden");
  document.getElementById("app-shell").classList.add("hidden");
  document.getElementById("lock-screen").classList.remove("hidden");
});

(async () => {
  let autoPin = sessionStorage.getItem(SESSION_PIN_KEY);
  if (!autoPin) {
    const rem = localStorage.getItem(REMEMBER_PIN_KEY);
    if (rem) {
      try {
        autoPin = b64ToUtf8(rem);
      } catch (_) {}
    }
  }
  if (autoPin) {
    try {
      await loadStateWithPin(autoPin);
      currentPin = autoPin;
      document.getElementById("lock-screen").classList.add("hidden");
      document.getElementById("app-shell").classList.remove("hidden");
      document.getElementById("quick-task-due").value = appState.evening_brief.tomorrow;
      renderDashboard();
    } catch (_) {
      sessionStorage.removeItem(SESSION_PIN_KEY);
      localStorage.removeItem(REMEMBER_PIN_KEY);
    }
  }
})();
