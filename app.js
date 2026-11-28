/* Ops Hub — Client-side AES-256-GCM Decryption + Mobile Decision Controller */

const STORAGE_CFG_ENC = "herbert_ops_cfg_v2";
const REMEMBER_PIN_KEY = "herbert_ops_remember_pin_v2";
const SESSION_PIN_KEY = "herbert_ops_session_pin_v2";

let currentPin = "";
let appState = null;
let runtimeCfg = { ghRepo: "", ghToken: "", tdToken: "" };

let decisions = {
  mitIds: new Set(),
  taskMoves: {},
  zaloResolved: {},
  webSyncedIds: new Set(),
  newTasks: []
};

function showToast(msg, isError = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.style.background = isError ? "#7f1d1d" : "#065f46";
  el.style.borderColor = isError ? "#ef4444" : "#10b981";
  el.classList.remove("hidden");
  setTimeout(() => el.classList.add("hidden"), 3200);
}

// --- WebCrypto PBKDF2 + AES-256-GCM helpers ---
function b64ToBytes(b64) {
  const clean = String(b64 || "").replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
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

// Read #pair=... WITHOUT wiping hash until unlock succeeds
function peekPairingHash() {
  if (!location.hash.startsWith("#pair=")) return null;
  try {
    const raw = decodeURIComponent(location.hash.slice(6));
    return JSON.parse(atob(raw));
  } catch (_) {
    return null;
  }
}

async function loadStateWithPin(pin) {
  const pairData = peekPairingHash();
  const saved = localStorage.getItem(STORAGE_CFG_ENC);

  if (saved && !pairData) {
    try {
      runtimeCfg = await decryptEnvelope(JSON.parse(saved), pin);
    } catch (_) {
      // Continue; static encrypted_state.json will still validate the PIN
    }
  } else if (pairData) {
    runtimeCfg = {
      ghRepo: pairData.ghRepo || runtimeCfg.ghRepo,
      ghToken: pairData.ghToken || runtimeCfg.ghToken,
      tdToken: pairData.tdToken || runtimeCfg.tdToken
    };
  }

  let envelope = null;
  let fetchErr = "";

  // 1. Try GitHub Private Repo API first if paired
  if (runtimeCfg.ghRepo && runtimeCfg.ghToken) {
    try {
      const apiUrl = `https://api.github.com/repos/${runtimeCfg.ghRepo}/contents/web/data/encrypted_state.json`;
      const res = await fetch(apiUrl, {
        headers: {
          Authorization: `Bearer ${runtimeCfg.ghToken}`,
          Accept: "application/vnd.github+json"
        },
        cache: "no-store"
      });
      if (res.ok) {
        const meta = await res.json();
        envelope = JSON.parse(atob(String(meta.content || "").replace(/\s+/g, "")));
      }
    } catch (e) {
      fetchErr = e.message;
    }
  }

  // 2. Always available fallback: ./data/encrypted_state.json (works on every browser & iOS/Android Home Screen PWA!)
  if (!envelope) {
    const res = await fetch(`./data/encrypted_state.json?t=${Date.now()}`, { cache: "no-store" });
    if (!res.ok) {
      const e = new Error(`Gói dữ liệu đang cập nhật trên GitHub Pages (HTTP ${res.status}). Chờ 15 giây rồi bấm lại.`);
      e.isNetwork = true;
      throw e;
    }
    envelope = await res.json();
  }

  let state;
  try {
    state = await decryptEnvelope(envelope, pin);
  } catch (_) {
    const e = new Error("Mã mở khóa không đúng. Bấm biểu tượng 👁 để kiểm tra ký tự vừa nhập.");
    e.isAuth = true;
    throw e;
  }

  // Persist pairing config only AFTER PIN is verified, then clear #pair from URL
  if (pairData) {
    const encCfg = await encryptLocalObject(runtimeCfg, pin);
    localStorage.setItem(STORAGE_CFG_ENC, JSON.stringify(encCfg));
    history.replaceState(null, "", location.pathname + location.search);
  }

  return state;
}

// --- Date helpers ---
function addDaysIso(isoDate, days) {
  const [y, m, d] = isoDate.split("-").map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d + days));
  return dt.toISOString().slice(0, 10);
}

function fmtShortDate(iso) {
  if (!iso) return "Không hạn";
  const parts = iso.slice(0, 10).split("-");
  return `${Number(parts[2])}/${Number(parts[1])}`;
}

function countDecisions() {
  return (
    Object.keys(decisions.taskMoves).length +
    Object.keys(decisions.zaloResolved).length +
    decisions.webSyncedIds.size +
    decisions.newTasks.length
  );
}

function updateActionBar() {
  const total = countDecisions();
  const bar = document.getElementById("action-bar");
  document.getElementById("pending-count").textContent = String(total);
  bar.classList.toggle("hidden", total === 0);

  const mitCount = decisions.mitIds.size;
  const pillMit = document.getElementById("pill-mit");
  document.getElementById("val-mit").textContent = `${mitCount} / 3`;
  pillMit.className = "metric-pill " + (mitCount >= 1 && mitCount <= 3 ? "ok" : mitCount > 3 ? "danger" : "warn");
}

function renderDashboard() {
  if (!appState) return;
  const eb = appState.evening_brief;

  document.getElementById("sync-timestamp").textContent = `Cập nhật: ${appState.generated_at_label || eb.today}`;

  if (decisions.mitIds.size === 0 && Object.keys(decisions.taskMoves).length === 0) {
    (eb.p1_work_tasks || []).slice(0, 3).forEach((t) => decisions.mitIds.add(t.id));
  }

  const pileCount = eb.guardrail_alerts.due_through_tomorrow_count || 0;
  document.getElementById("val-pileup").textContent = String(pileCount);
  document.getElementById("pill-pileup").className = "metric-pill " + (pileCount > 5 ? "danger" : "ok");

  const zaloCount = (eb.zalo_confirm_pending || []).length;
  document.getElementById("val-zalo").textContent = String(zaloCount);
  document.getElementById("badge-zalo").textContent = String(zaloCount);
  document.getElementById("pill-zalo").className = "metric-pill " + (zaloCount > 0 ? "warn" : "ok");

  const inboxCount = (eb.inbox_items || []).length;
  document.getElementById("val-inbox").textContent = String(inboxCount);
  document.getElementById("pill-inbox").className = "metric-pill " + (inboxCount > 0 ? "warn" : "ok");

  const webCount = (eb.web_sync_pending || []).length;
  document.getElementById("badge-web").textContent = String(webCount);

  const candidates = eb.candidates_for_tomorrow_mit || [];
  document.getElementById("count-candidates").textContent = `${candidates.length} việc`;
  const mitContainer = document.getElementById("mit-list");
  mitContainer.innerHTML = "";

  const baseTomorrow = eb.tomorrow;
  const plus2 = addDaysIso(baseTomorrow, 1);
  const plus3 = addDaysIso(baseTomorrow, 2);

  candidates.forEach((task) => {
    const isMit = decisions.mitIds.has(task.id);
    const mv = decisions.taskMoves[task.id];
    const card = document.createElement("div");
    card.className = "task-card" + (isMit ? " mit-selected" : "") + (mv && mv.action === "done" ? " actioned" : "");

    let decisionBadge = "";
    if (mv) {
      if (mv.action === "done") decisionBadge = `<span class="pill decision">✓ Sẽ đóng hoàn thành</span>`;
      else if (mv.action === "waiting") decisionBadge = `<span class="pill decision">⏳ Chuyển @waiting</span>`;
      else if (mv.date) decisionBadge = `<span class="pill decision">→ Dời ${fmtShortDate(mv.date)} (${mv.priority || task.priority})</span>`;
      else if (mv.priority) decisionBadge = `<span class="pill decision">Ưu tiên → ${mv.priority.toUpperCase()}</span>`;
    }

    card.innerHTML = `
      <div class="card-top">
        <p class="card-title">${escapeHtml(task.title)}</p>
      </div>
      <div class="badges-row">
        <span class="pill ${task.priority}">${task.priority.toUpperCase()}</span>
        <span class="pill">Hạn: ${fmtShortDate(task.due)}</span>
        ${decisionBadge}
      </div>
      <div class="chip-actions">
        <button class="chip ${isMit ? "active-mit" : ""}" data-act="toggle-mit" data-id="${task.id}">
          ${isMit ? "★ MIT P1" : "☆ Chọn MIT"}
        </button>
        <button class="chip ${mv && mv.date === plus2 ? "active-move" : ""}" data-act="move-date" data-id="${task.id}" data-date="${plus2}">
          Dời ${fmtShortDate(plus2)}
        </button>
        <button class="chip ${mv && mv.date === plus3 ? "active-move" : ""}" data-act="move-date" data-id="${task.id}" data-date="${plus3}">
          Dời ${fmtShortDate(plus3)}
        </button>
        <button class="chip ${mv && mv.action === "waiting" ? "active-move" : ""}" data-act="waiting" data-id="${task.id}">
          @waiting
        </button>
        <button class="chip ${mv && mv.action === "done" ? "active-done" : ""}" data-act="done" data-id="${task.id}">
          ✓ Xong
        </button>
      </div>
    `;
    mitContainer.appendChild(card);
  });

  // Inbox block
  const inboxSec = document.getElementById("inbox-section");
  const inboxList = document.getElementById("inbox-list");
  inboxList.innerHTML = "";
  if (inboxCount > 0) {
    inboxSec.classList.remove("hidden");
    eb.inbox_items.forEach((it) => {
      const mv = decisions.taskMoves[it.todoist_id];
      const div = document.createElement("div");
      div.className = "task-card";
      div.innerHTML = `
        <p class="card-title">${escapeHtml(it.title)}</p>
        <div class="badges-row">
          <span class="pill">Inbox</span>
          ${mv ? `<span class="pill decision">${mv.action === "done" ? "✓ Đã xong" : "→ Lên lịch " + fmtShortDate(mv.date)}</span>` : ""}
        </div>
        <div class="chip-actions">
          <button class="chip" data-act="move-date" data-id="${it.todoist_id}" data-date="${plus2}">Lên lịch ${fmtShortDate(plus2)}</button>
          <button class="chip" data-act="done" data-id="${it.todoist_id}">✓ Làm xong (&lt;2p)</button>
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
      const mv = decisions.taskMoves[st.todoist_id];
      const div = document.createElement("div");
      div.className = "task-card";
      div.innerHTML = `
        <p class="card-title">${escapeHtml(st.title)}</p>
        <div class="badges-row">
          <span class="pill ${st.priority}">${st.priority.toUpperCase()}</span>
          <span class="pill">Ngâm ${st.age_days} ngày · Dời ${st.reschedule_count} lần</span>
          ${mv ? `<span class="pill decision">→ ${mv.action}</span>` : ""}
        </div>
        <div class="chip-actions">
          <button class="chip" data-act="waiting" data-id="${st.todoist_id}">Giao Học vụ (@waiting &amp; hạ P2)</button>
          <button class="chip" data-act="done" data-id="${st.todoist_id}">✓ Đóng dứt điểm</button>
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
      const dec = decisions.zaloResolved[zc.id];
      const div = document.createElement("div");
      div.className = "task-card";
      div.innerHTML = `
        <div class="badges-row">
          ${zc.school_name ? `<span class="pill school">${escapeHtml(zc.school_name)}</span>` : `<span class="pill">Zalo Giáo vụ</span>`}
          ${dec ? `<span class="pill decision">→ ${dec.label}</span>` : ""}
        </div>
        <p class="card-title" style="margin-bottom:10px">${escapeHtml(zc.content)}</p>
        <div class="chip-actions">
          <button class="chip ${dec && dec.action === "create_task" ? "active-mit" : ""}" data-zalo="create_task" data-zid="${zc.id}" data-text="${escapeAttr(zc.content)}">+ Tạo Task P2</button>
          <button class="chip ${dec && dec.action === "done" ? "active-done" : ""}" data-zalo="done" data-zid="${zc.id}">✓ Đã rõ / Đã xử lý</button>
          <button class="chip ${dec && dec.action === "skip" ? "active-move" : ""}" data-zalo="skip" data-zid="${zc.id}">Bỏ qua</button>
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
      const checked = decisions.webSyncedIds.has(wl.id);
      const div = document.createElement("div");
      div.className = "task-card" + (checked ? " mit-selected" : "");
      div.innerHTML = `
        <div class="badges-row">
          <span class="pill">${escapeHtml(wl.action_type)}</span>
          ${wl.school_name ? `<span class="pill school">${escapeHtml(wl.school_name)}</span>` : ""}
          <span class="pill">${fmtShortDate(wl.event_date)}</span>
        </div>
        <p class="card-title" style="margin-bottom:10px">${escapeHtml(wl.summary)}</p>
        <div class="chip-actions">
          <button class="chip ${checked ? "active-done" : ""}" data-webid="${wl.id}">
            ${checked ? "✓ Đã cập nhật lên Web AVS" : "Đánh dấu: Đã lên Web AVS"}
          </button>
        </div>
      `;
      webList.appendChild(div);
    });
  }

  updateActionBar();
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

document.getElementById("btn-toggle-pin").addEventListener("click", () => {
  const inp = document.getElementById("pin-input");
  inp.type = inp.type === "password" ? "text" : "password";
});

document.addEventListener("click", (e) => {
  const tabBtn = e.target.closest(".tab-btn");
  if (tabBtn) {
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.add("hidden"));
    tabBtn.classList.add("active");
    document.getElementById(tabBtn.dataset.tab).classList.remove("hidden");
    return;
  }

  const chip = e.target.closest(".chip");
  if (!chip) return;

  if (chip.dataset.act === "toggle-mit") {
    const id = chip.dataset.id;
    if (decisions.mitIds.has(id)) {
      decisions.mitIds.delete(id);
      decisions.taskMoves[id] = { action: "priority", priority: "p2" };
    } else {
      if (decisions.mitIds.size >= 3) {
        showToast("Luật Eisenhower: Tối đa 3 việc MIT (P1) trong ngày!", true);
        return;
      }
      decisions.mitIds.add(id);
      decisions.taskMoves[id] = { action: "mit", date: appState.evening_brief.tomorrow, priority: "p1" };
    }
    renderDashboard();
  } else if (chip.dataset.act === "move-date") {
    const id = chip.dataset.id;
    decisions.mitIds.delete(id);
    decisions.taskMoves[id] = { action: "move", date: chip.dataset.date, priority: "p2" };
    renderDashboard();
  } else if (chip.dataset.act === "waiting") {
    const id = chip.dataset.id;
    decisions.mitIds.delete(id);
    decisions.taskMoves[id] = { action: "waiting", priority: "p2" };
    renderDashboard();
  } else if (chip.dataset.act === "done") {
    const id = chip.dataset.id;
    decisions.mitIds.delete(id);
    decisions.taskMoves[id] = { action: "done" };
    renderDashboard();
  } else if (chip.dataset.zalo) {
    const zid = Number(chip.dataset.zid);
    const act = chip.dataset.zalo;
    const labels = { create_task: "Tạo Task P2", done: "Đã xử lý", skip: "Bỏ qua" };
    decisions.zaloResolved[zid] = { action: act, label: labels[act], content: chip.dataset.text || "" };
    renderDashboard();
  } else if (chip.dataset.webid) {
    const wid = Number(chip.dataset.webid);
    if (decisions.webSyncedIds.has(wid)) decisions.webSyncedIds.delete(wid);
    else decisions.webSyncedIds.add(wid);
    renderDashboard();
  }
});

document.getElementById("btn-auto-spread").addEventListener("click", () => {
  if (!appState) return;
  const eb = appState.evening_brief;
  const candidates = eb.candidates_for_tomorrow_mit || [];
  let idx = 0;
  candidates.forEach((t) => {
    if (decisions.mitIds.has(t.id)) {
      decisions.taskMoves[t.id] = { action: "mit", date: eb.tomorrow, priority: "p1" };
    } else {
      const offset = (idx % 3) + 1;
      const targetDate = addDaysIso(eb.tomorrow, offset);
      decisions.taskMoves[t.id] = { action: "move", date: targetDate, priority: "p2" };
      idx++;
    }
  });
  showToast(`Đã giữ ${decisions.mitIds.size} MIT và rải đều ${idx} việc sang 3 ngày kế tiếp!`);
  renderDashboard();
});

document.getElementById("quick-add-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const titleEl = document.getElementById("quick-task-title");
  const priEl = document.getElementById("quick-task-pri");
  const dueEl = document.getElementById("quick-task-due");
  const title = titleEl.value.trim();
  if (!title) return;
  decisions.newTasks.push({
    title,
    priority: priEl.value,
    due_date: dueEl.value || appState.evening_brief.tomorrow
  });
  titleEl.value = "";
  showToast("Đã thêm vào hàng đợi đồng bộ!");
  updateActionBar();
});

document.getElementById("btn-reset-actions").addEventListener("click", () => {
  decisions = { mitIds: new Set(), taskMoves: {}, zaloResolved: {}, webSyncedIds: new Set(), newTasks: [] };
  renderDashboard();
});

async function pushDecisions() {
  const btn = document.getElementById("btn-push-actions");
  btn.disabled = true;
  btn.textContent = "Đang đồng bộ...";

  const payload = {
    submitted_at: new Date().toISOString(),
    mit_ids: Array.from(decisions.mitIds),
    task_moves: decisions.taskMoves,
    zalo_resolved: decisions.zaloResolved,
    web_synced_ids: Array.from(decisions.webSyncedIds),
    new_tasks: decisions.newTasks
  };

  let syncedChannels = [];
  try {
    if (runtimeCfg.tdToken) {
      const priMap = { p1: 4, p2: 3, p3: 2, p4: 1 };
      for (const [tid, mv] of Object.entries(decisions.taskMoves)) {
        if (mv.action === "done") {
          await fetch(`https://api.todoist.com/rest/v2/tasks/${tid}/close`, {
            method: "POST",
            headers: { Authorization: `Bearer ${runtimeCfg.tdToken}` }
          });
        } else {
          const body = {};
          if (mv.priority) body.priority = priMap[mv.priority] || 2;
          if (mv.date) body.due_date = mv.date;
          await fetch(`https://api.todoist.com/rest/v2/tasks/${tid}`, {
            method: "POST",
            headers: {
              Authorization: `Bearer ${runtimeCfg.tdToken}`,
              "Content-Type": "application/json"
            },
            body: JSON.stringify(body)
          });
        }
      }
      for (const nt of decisions.newTasks) {
        await fetch("https://api.todoist.com/rest/v2/tasks", {
          method: "POST",
          headers: {
            Authorization: `Bearer ${runtimeCfg.tdToken}`,
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            content: nt.title,
            priority: priMap[nt.priority] || 3,
            due_date: nt.due_date
          })
        });
      }
      syncedChannels.push("Todoist trực tiếp");
    }

    if (runtimeCfg.ghRepo && runtimeCfg.ghToken) {
      const encActions = await encryptLocalObject(payload, currentPin);
      const path = "inbox/mobile_actions_encrypted.json";
      const apiUrl = `https://api.github.com/repos/${runtimeCfg.ghRepo}/contents/${path}`;
      let sha = undefined;
      const getRes = await fetch(apiUrl, {
        headers: {
          Authorization: `Bearer ${runtimeCfg.ghToken}`,
          Accept: "application/vnd.github+json"
        }
      });
      if (getRes.ok) {
        const meta = await getRes.json();
        sha = meta.sha;
      }
      const putBody = {
        message: `Mobile Ops remote action (${new Date().toISOString().slice(0, 16)})`,
        content: btoa(JSON.stringify(encActions, null, 2))
      };
      if (sha) putBody.sha = sha;
      const putRes = await fetch(apiUrl, {
        method: "PUT",
        headers: {
          Authorization: `Bearer ${runtimeCfg.ghToken}`,
          Accept: "application/vnd.github+json",
          "Content-Type": "application/json"
        },
        body: JSON.stringify(putBody)
      });
      if (!putRes.ok) throw new Error(`GitHub API lỗi ${putRes.status}`);
      syncedChannels.push("GitHub Private Queue");
    }

    if (syncedChannels.length === 0) {
      await navigator.clipboard.writeText(`Áp dụng quyết định Ops: ${JSON.stringify(payload)}`);
      showToast("Đã chép lệnh! Dán vào chat Gemini hoặc mở ⚙ gắn GitHub/Todoist.");
    } else {
      showToast(`Đồng bộ thành công qua ${syncedChannels.join(" + ")}!`);
      decisions = { mitIds: decisions.mitIds, taskMoves: {}, zaloResolved: {}, webSyncedIds: new Set(), newTasks: [] };
      renderDashboard();
    }
  } catch (err) {
    showToast(`Lỗi đồng bộ: ${err.message}`, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "🚀 Đồng bộ ngay";
  }
}

document.getElementById("btn-push-actions").addEventListener("click", pushDecisions);

document.getElementById("unlock-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pin = document.getElementById("pin-input").value.trim();
  const remember = document.getElementById("remember-device").checked;
  const errEl = document.getElementById("lock-error");
  const submitBtn = e.target.querySelector("button[type='submit']");
  errEl.classList.add("hidden");
  submitBtn.disabled = true;
  submitBtn.textContent = "Đang giải mã AES-256...";
  try {
    appState = await loadStateWithPin(pin);
    currentPin = pin;
    sessionStorage.setItem(SESSION_PIN_KEY, pin);
    if (remember) {
      localStorage.setItem(REMEMBER_PIN_KEY, btoa(encodeURIComponent(pin)));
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
    submitBtn.textContent = "Mở bảng điều khiển";
  }
});

document.getElementById("btn-refresh").addEventListener("click", async () => {
  if (!currentPin) return;
  try {
    appState = await loadStateWithPin(currentPin);
    renderDashboard();
    showToast("Đã tải dữ liệu mới nhất!");
  } catch (err) {
    showToast("Không thể làm mới dữ liệu", true);
  }
});

document.getElementById("btn-settings").addEventListener("click", () => {
  document.getElementById("cfg-gh-repo").value = runtimeCfg.ghRepo || "";
  document.getElementById("cfg-gh-token").value = runtimeCfg.ghToken || "";
  document.getElementById("cfg-td-token").value = runtimeCfg.tdToken || "";
  document.getElementById("settings-modal").classList.remove("hidden");
});

document.getElementById("btn-close-settings").addEventListener("click", () => {
  document.getElementById("settings-modal").classList.add("hidden");
});

document.getElementById("btn-save-settings").addEventListener("click", async () => {
  runtimeCfg = {
    ghRepo: document.getElementById("cfg-gh-repo").value.trim(),
    ghToken: document.getElementById("cfg-gh-token").value.trim(),
    tdToken: document.getElementById("cfg-td-token").value.trim()
  };
  if (currentPin) {
    const encCfg = await encryptLocalObject(runtimeCfg, currentPin);
    localStorage.setItem(STORAGE_CFG_ENC, JSON.stringify(encCfg));
  }
  document.getElementById("settings-modal").classList.add("hidden");
  showToast("Đã mã hóa & lưu cấu hình trên máy!");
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
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("./sw.js?v=2").catch(() => {});
  }
  let autoPin = sessionStorage.getItem(SESSION_PIN_KEY);
  if (!autoPin) {
    const rem = localStorage.getItem(REMEMBER_PIN_KEY);
    if (rem) {
      try {
        autoPin = decodeURIComponent(atob(rem));
      } catch (_) {}
    }
  }
  if (autoPin) {
    try {
      appState = await loadStateWithPin(autoPin);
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
