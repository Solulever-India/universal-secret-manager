// Universal Secret Manager UI. Values are write-only, except an audited, role-gated, masked reveal.
"use strict";

const $ = (s, el = document) => el.querySelector(s);
const ROLES = ["viewer", "editor", "admin"];
let ME = null;

// ---- helpers -------------------------------------------------------------------------------------------------
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v !== false && v != null) el.setAttribute(k, v === true ? "" : v);
  }
  for (const k of kids.flat()) if (k !== "" && k != null) el.append(k instanceof Node ? k : document.createTextNode(k));
  return el;
}

async function api(method, path, body) {
  const opt = { method, headers: { "x-csrf-token": ME?.csrf || "" }, credentials: "same-origin", cache: "no-store" };
  if (body instanceof FormData) opt.body = body;
  else if (body) { opt.body = JSON.stringify(body); opt.headers["content-type"] = "application/json"; }
  const r = await fetch(path, opt);
  if (r.status === 401) { location.hash = "#/login"; throw new Error("signed out"); }
  const data = r.headers.get("content-type")?.includes("json") ? await r.json() : {};
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

const ICONS = {
  lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  vault: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  list: '<path d="M9 6h11M9 12h11M9 18h11"/><circle cx="4.5" cy="6" r="1"/><circle cx="4.5" cy="12" r="1"/><circle cx="4.5" cy="18" r="1"/>',
  grid: '<rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/>',
  users: '<circle cx="9" cy="8" r="3.5"/><path d="M2.5 20a6.5 6.5 0 0 1 13 0"/><path d="M16 4.5a3.5 3.5 0 0 1 0 7M18 14.5a6.5 6.5 0 0 1 3.5 5.5"/>',
  logout: '<path d="M9 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h3"/><path d="M16 17l5-5-5-5M21 12H9"/>',
  box: '<path d="M21 8l-9-5-9 5 9 5 9-5z"/><path d="M3 8v8l9 5 9-5V8"/><path d="M12 13v8"/>',
  key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.7 12.3L20 3M16 7l3 3M14 9l2 2"/>',
  eye: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  eyeoff: '<path d="M3 3l18 18"/><path d="M10.6 5.1A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4.2M6.6 6.6C3.9 8.4 2 12 2 12s3.5 7 10 7a9.7 9.7 0 0 0 5.4-1.6"/><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2"/>',
  edit: '<path d="M4 20h4L19 9l-4-4L4 16v4z"/><path d="M14 6l4 4"/>',
  trash: '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  history: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l3 3"/>',
  restore: '<path d="M9 14L4 9l5-5"/><path d="M4 9h11a5 5 0 0 1 0 10h-4"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h8"/>',
  shield: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z"/><path d="M9 12l2 2 4-4"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>',
  inbox: '<path d="M3 13h5l1.5 3h5l1.5-3h5"/><path d="M5.5 5h13L21 13v6H3v-6z"/>',
  settings: '<path d="M4 6h9M17 6h3M4 12h3M11 12h9M4 18h11M19 18h1"/><circle cx="15" cy="6" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="17" cy="18" r="2"/>',
  upload: '<path d="M12 15V4M7 9l5-5 5 5"/><path d="M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"/>',
  chevron: '<path d="M9 6l6 6-6 6"/>',
  check: '<circle cx="12" cy="12" r="9"/><path d="M8 12l3 3 5-6"/>',
  alert: '<path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18h.01"/>',
  rename: '<path d="M4 17h9M4 7h16"/><path d="M15 12h5"/><path d="M17 15l3-3-3-3"/>',
};
function icon(name) {
  const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("class", "i"); s.setAttribute("aria-hidden", "true");
  s.innerHTML = ICONS[name] || "";
  return s;
}
const GOOGLE_G = '<svg viewBox="0 0 48 48" aria-hidden="true"><path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.4-.4-3.5z"/><path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z"/><path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-8l-6.5 5C9.5 39.6 16.2 44 24 44z"/><path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C37 39.2 44 34 44 24c0-1.3-.1-2.4-.4-3.5z"/></svg>';
const initials = (e) => (e || "?").split("@")[0].split(/[._-]/).map((p) => p[0] || "").join("").slice(0, 2).toUpperCase();
const envKind = (banner) => (/non[-_ ]?pro?d/i.test(banner || "") ? "nonprod" : /\bprod/i.test(banner || "") ? "prod" : "nonprod");
const pageHead = (iconName, ...title) => h("div", { class: "page-head" }, iconName ? h("span", { class: "hicon" }, icon(iconName)) : "", h("h2", {}, ...title));
const btn = (attrs, iconName, label) => h("button", attrs, iconName ? icon(iconName) : "", label);

function toast(msg, isErr = false) {
  const t = h("div", { class: "toast" + (isErr ? " err" : "") }, icon(isErr ? "alert" : "check"), h("span", {}, msg));
  $("#toasts").append(t);
  setTimeout(() => t.remove(), isErr ? 9000 : 5000);
}

const fmt = (d) => (d ? new Date(d).toLocaleString() : "");
const ago = (d) => {
  if (!d) return "";
  const s = (Date.now() - new Date(d)) / 1000;
  return s < 60 ? "just now" : s < 3600 ? `${Math.floor(s / 60)} min ago` : s < 86400 ? `${Math.floor(s / 3600)} h ago` : fmt(d);
};
// Compact "time since" for list rows; the full date goes in the title.
const rel = (d) => {
  if (!d) return "";
  const s = Math.max(0, (Date.now() - new Date(d)) / 1000);
  return s < 60 ? "just now" : s < 3600 ? `${Math.floor(s / 60)} min ago` : s < 86400 ? `${Math.floor(s / 3600)} h ago`
    : s < 30 * 86400 ? `${Math.floor(s / 86400)} d ago` : s < 365 * 86400 ? `${Math.floor(s / (30 * 86400))} mo ago` : `${Math.floor(s / (365 * 86400))} y ago`;
};
const ms = (d) => (d ? Date.parse(d) : null);
const fmtDate = (d) => new Date(d).toLocaleString([], { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
// Time cell: "3 h ago" (+ the date when detail). d undefined = still loading, null = unknown, exact=false = on or before.
function timeCell(cls, label, d, exact = true, detail = false) {
  if (d === undefined) return h("span", { class: `tcell ${cls} muted` }, "…");
  if (!d) return h("span", { class: `tcell ${cls} muted`, title: `${label}: unknown` }, "—");
  return h("span", { class: `tcell ${cls}`, title: `${label} ${exact ? "" : "on or before "}${fmt(d)}` },
    h("span", {}, `${exact ? "" : "≥ "}${rel(d)}`), detail ? h("small", {}, fmtDate(d)) : "");
}

// Sortable column headers: click a column to sort by it, click it again to reverse. Remembered per list.
const DATE_COLS = ["created", "modified"];
function sortState(storeKey, keys, def = { key: "modified", dir: "desc" }) {
  let saved = "";
  try { saved = localStorage.getItem(storeKey) || ""; } catch { /* storage blocked: default */ }
  const [key, dir] = saved.split(":");
  const st = keys.includes(key) ? { key, dir: dir === "asc" || dir === "desc" ? dir : DATE_COLS.includes(key) ? "desc" : "asc" } : { ...def };
  st.save = () => { try { localStorage.setItem(storeKey, `${st.key}:${st.dir}`); } catch { /* not remembered */ } };
  return st;
}
function sortHead(st, key, label, onChange) {
  const on = st.key === key;
  return h("button", { type: "button", class: "sorth" + (on ? " on" : ""), "data-sort": key, title: `Sort by ${label.toLowerCase()}`,
    "aria-label": `${label}${on ? `, sorted ${st.dir === "asc" ? "ascending" : "descending"}` : ""}`,
    onclick: () => {
      if (on) st.dir = st.dir === "asc" ? "desc" : "asc";
      else { st.key = key; st.dir = DATE_COLS.includes(key) ? "desc" : "asc"; }    // dates: newest first; text: A-Z
      st.save(); onChange();
    } }, label, h("span", { class: "arr", "aria-hidden": "true" }, on ? (st.dir === "asc" ? "▲" : "▼") : "↕"));
}
// Comparator for a sort state. get(item, key) -> string | number | null. Unknown dates always last; ties by name.
const cmpBy = (st, get, nameOf) => (a, b) => {
  const x = get(a, st.key), y = get(b, st.key);
  const tie = nameOf(a).localeCompare(nameOf(b));
  if (x == null || y == null) return x == null && y == null ? tie : x == null ? 1 : -1;
  const c = typeof x === "string" ? x.localeCompare(y) : x - y;
  return (st.dir === "asc" ? c : -c) || tie;
};
const enc = encodeURIComponent;
const can = (role) => ME && ROLES.indexOf(ME.role) >= ROLES.indexOf(role);
const envOf = (bundle) => (bundle.includes("--") ? bundle.split("--")[0] : "other");
const groupOf = (bundle) => (bundle.includes("--") ? bundle.slice(bundle.indexOf("--") + 2) : bundle);
function envClass(env) {
  let n = 0; for (const c of env) n = (n * 31 + c.charCodeAt(0)) >>> 0;
  return "c" + (n % 8);
}
const envBadge = (env) => h("span", { class: `env ${envClass(env)}` }, env);
const crumbs = (...parts) => h("div", { class: "crumbs" },
  parts.flatMap((p, i) => [i ? h("span", { class: "sep" }, "›") : "", p.href ? h("a", { href: p.href }, p.label) : h("span", {}, p.label)]));
const empty = (iconName, text) => h("div", { class: "empty" }, h("div", { class: "big" }, icon(iconName)), h("p", {}, text));
const searchBox = (ph, value = "") => h("input", { class: "search", type: "search", placeholder: `${ph}  ( / )`, value, autocomplete: "off" });

// Action menu behind an edit icon. items = [{label, icon, href | onclick, danger}]; falsy items are skipped.
let closeOpenMenu = null;
function menu(label, items) {
  items = items.filter(Boolean);
  if (!items.length) return "";
  const pop = h("div", { class: "menu-pop", role: "menu", hidden: true });
  const trig = h("button", { type: "button", class: "icon-btn", title: label, "aria-label": label, "aria-haspopup": "menu", "aria-expanded": "false" }, icon("edit"));
  const wrap = h("div", { class: "menu" }, trig, pop);
  const entries = () => [...pop.querySelectorAll("[role=menuitem]")];
  const close = () => {
    pop.hidden = true; trig.setAttribute("aria-expanded", "false");
    document.removeEventListener("click", outside, true);
    if (closeOpenMenu === close) closeOpenMenu = null;
  };
  const outside = (e) => { if (!wrap.contains(e.target)) close(); };
  const open = () => {
    closeOpenMenu?.();
    pop.hidden = false; trig.setAttribute("aria-expanded", "true");
    const r = trig.getBoundingClientRect();
    pop.classList.toggle("up", r.bottom + pop.offsetHeight + 12 > window.innerHeight && r.top > pop.offsetHeight + 12);
    document.addEventListener("click", outside, true);
    closeOpenMenu = close;
    entries()[0]?.focus();
  };
  pop.append(...items.map((it) => {
    const attrs = { role: "menuitem", class: "menu-item" + (it.danger ? " danger" : ""),
      onclick: (e) => { e.stopPropagation(); close(); it.onclick?.(e); } };
    return it.href ? h("a", { ...attrs, href: it.href }, icon(it.icon), it.label) : h("button", { ...attrs, type: "button" }, icon(it.icon), it.label);
  }));
  trig.addEventListener("click", (e) => { e.preventDefault(); e.stopPropagation(); pop.hidden ? open() : close(); });
  wrap.addEventListener("keydown", (e) => {
    const list = entries(), i = list.indexOf(document.activeElement);
    if (e.key === "Escape" && !pop.hidden) { e.stopPropagation(); close(); trig.focus(); }
    else if ((e.key === "ArrowDown" || e.key === "ArrowUp") && !pop.hidden) {
      e.preventDefault(); e.stopPropagation();
      list[(i + (e.key === "ArrowDown" ? 1 : list.length - 1)) % list.length]?.focus();
    }
  });
  return wrap;
}
window.addEventListener("hashchange", () => closeOpenMenu?.());

const isProdEnv = (env) => /(^|[-_])prod(uction)?$/i.test(env);
// Delete a whole bundle: admin only, never prod, type the full name + a reason. The server keeps an encrypted backup.
function deleteBundleFlow(vid, bundle, after, isEmpty = false) {
  modal(`Delete bundle ${bundle}?`, [
    ...(isEmpty ? [{ node: h("p", {}, "This bundle has no keys. It is removed from the vault together with its old versions.") }] : [
      { node: h("p", { class: "alert" }, icon("alert"), h("span", {}, "Workloads that read this bundle stop getting their secrets on the next sync.")) },
      { node: h("p", { class: "muted" }, "An encrypted copy of the current version is kept, so an admin can restore it from Settings → Deleted bundles. Older versions are gone with the bundle.") }]),
    { name: "reason", label: "Why are you deleting it?", placeholder: "e.g. TICKET-123 environment decommissioned" },
    { name: "confirm", label: "Type the full bundle name to confirm", placeholder: bundle }],
    "Delete bundle", async (v) => {
      await api("POST", `/api/vaults/${enc(vid)}/bundles/${enc(bundle)}/delete`, { confirm: v.confirm.trim(), reason: v.reason.trim() });
      closeModal(); toast(isEmpty ? `Deleted ${bundle}.` : `Deleted ${bundle}. A backup was kept.`); after();
    }, { danger: true });
}

const RENAME_WARN = "Workloads reading the old key name break until their ExternalSecret is updated.";
// Rename a whole bundle: admin only, same environment, never prod. The vault cannot rename, so the server copies it,
// checks the copy and deletes the old bundle (with the same encrypted backup as Delete bundle).
function renameBundleFlow(vid, bundle, after) {
  const env = envOf(bundle);
  modal(`Rename bundle ${bundle}`, [
    { node: h("p", { class: "alert" }, icon("alert"), h("span", {}, `Workloads reading ${bundle} break until their ExternalSecret is updated to the new name.`)) },
    { node: h("p", { class: "muted" }, "The bundle is copied to the new name as version 1 and the old bundle is deleted. Older versions are not copied; an encrypted copy of the old bundle is kept in Settings → Deleted bundles.") },
    { node: h("label", {}, "New name", h("span", { class: "inline" }, h("code", { class: "pfx" }, `${env}--`),
      h("input", { name: "group", class: "full", value: groupOf(bundle), autocomplete: "off", spellcheck: "false" }))) },
    { name: "reason", label: "Why are you renaming it?", placeholder: "e.g. TICKET-123 align with service name" },
    { name: "confirm", label: "Type the current bundle name to confirm", placeholder: bundle }],
    "Rename bundle", async (v) => {
      const g = v.group.trim();
      if (!NAME_PART.test(g)) throw new Error("group: letters, digits, _ and single - only");
      const r = await api("POST", `/api/vaults/${enc(vid)}/bundles/${enc(bundle)}/rename`,
        { new_bundle: `${env}--${g}`, confirm: v.confirm.trim(), reason: v.reason.trim() });
      closeModal(); toast(`Renamed ${bundle} → ${r.bundle}.${r.backup_id ? " A backup of the old bundle was kept." : ""}`); after(r.bundle);
    }, { danger: true });
}

// Modal: fields = [{name, label, type, ...} | {node}], onOk(values) -> Promise. Errors stay inside the dialog.
function modal(title, fields, okLabel, onOk, { danger = false, cancel = "Cancel" } = {}) {
  const dlg = $("#dlg"), body = $("#dlg-body"), err = $("#dlg-err"), ok = $("#dlg-ok");
  $("#dlg-title").textContent = title;
  body.replaceChildren(...fields.map((f) => f.node || h("label", {}, f.label,
    f.type === "textarea" ? h("textarea", { name: f.name, autocomplete: "off", spellcheck: "false", class: f.masked ? "masked" : false })
      : f.type === "select" ? h("select", { name: f.name, class: "full" }, ...f.options.map((o) => h("option", { value: o, selected: o === f.value }, o)))
      : h("input", { name: f.name, type: f.type || "text", value: f.value || "", autocomplete: "off", placeholder: f.placeholder || false,
                     class: f.type === "checkbox" ? false : "full", ...(f.type === "checkbox" ? { checked: f.checked } : {}) }))));
  err.hidden = true; ok.hidden = !okLabel; ok.textContent = okLabel || ""; ok.className = danger ? "danger" : ""; ok.disabled = false;
  $("#dlg-cancel").textContent = cancel;
  $("#dlg-form").onsubmit = async (e) => {
    e.preventDefault();
    if (!onOk) return dlg.close();
    const vals = {};
    for (const el of body.querySelectorAll("[name]")) vals[el.name] = el.type === "file" ? el.files[0] : el.type === "checkbox" ? el.checked : el.value;
    ok.disabled = true;
    try { await onOk(vals, body); } catch (x) { err.textContent = x.message; err.hidden = false; ok.disabled = false; }
  };
  $("#dlg-cancel").onclick = closeModal;
  dlg.addEventListener("close", wipeDialog, { once: true });          // Esc key path
  dlg.showModal();
  body.querySelector("input:not([type=checkbox]),textarea")?.focus();
  return dlg;
}
// Wipe the dialog synchronously (a revealed value must not stay in the DOM), then close it.
function wipeDialog() {
  const dlg = $("#dlg");
  dlg.dispatchEvent(new Event("cleanup"));
  $("#dlg-body").replaceChildren();
  dlg.classList.remove("wide");
}
function closeModal() {
  wipeDialog();
  const dlg = $("#dlg");
  if (dlg.open) dlg.close();
}

// ---- views ---------------------------------------------------------------------------------------------------
const orgBlock = (logo, orgName) => (logo || orgName ? h("div", { class: "org-block" },
  logo ? h("img", { class: "org-logo", src: logo, alt: orgName ? `${orgName} logo` : "Organization logo" }) : "",
  orgName ? h("div", { class: "org-name" }, orgName) : "") : "");
const cardTop = () => [h("span", { class: "mark lg" }, icon("lock")), h("h2", {}, "Sign in")];

async function viewLogin(q) {
  document.body.classList.add("login-page");
  const msg = { denied: "This account is not allowed. Ask an admin to add you.", oauth: "Google sign-in failed. Try again." }[q.get("e")];
  const feat = (i, title, text) => h("li", {}, h("span", { class: "fi" }, icon(i)), h("div", {}, h("b", {}, title), h("span", {}, text)));
  const b = ME.branding || {};
  const side = h("aside", { class: "login-side" },
    h("div", { class: "brand-lg" }, h("span", { class: "mark" }, icon("lock")), "Secret Manager",
      b.org_name ? h("span", { class: "org-tag" }, b.org_name) : ""),
    h("h1", {}, "Every secret in one place. ", h("span", { class: "grad" }, "Every access on record.")),
    h("ul", { class: "features" },
      feat("eyeoff", "Hidden by default", "Values stay masked. A reveal needs the right role and a reason, and closes itself."),
      feat("history", "Versioned", "Each change is a new vault version you can compare and restore."),
      feat("shield", "Audited", "Every view and every change is written to the audit log.")));
  const card = h("div", { class: "login-card" }, ...cardTop(),
    ME.banner ? h("span", { class: `banner ${envKind(ME.banner)}` }, ME.banner) : "",
    msg ? h("p", { class: "alert" }, icon("alert"), h("span", {}, msg)) : "");
  if (ME.dev_login) {
    const email = h("input", { type: "email", placeholder: "you@example.com", class: "full" });
    card.append(h("p", { class: "note" }, "DEV LOGIN - test vaults only"), email,
      h("button", { class: "full", onclick: async () => {
        const f = new FormData(); f.append("email", email.value);
        try { await api("POST", "/auth/dev", f); await boot(); } catch (x) { toast(x.message, true); }
      } }, "Sign in (dev)"));
  } else {
    const g = h("button", { class: "gbtn", onclick: () => (location.href = "/auth/login") });
    g.innerHTML = GOOGLE_G; g.append("Sign in with Google");
    card.append(h("p", { class: "muted" }, "Use your company Google account."), g);
  }
  card.append(h("p", { class: "fine" }, "Access is granted by an admin."));
  return h("div", { class: "login-wrap" }, side,
    h("section", { class: "login-main" }, h("div", { class: "login-stack" }, orgBlock(b.logo, b.org_name), card)));
}

async function viewVaults() {
  const vaults = await api("GET", "/api/vaults");
  if (vaults.length === 1 && vaults[0].kind !== "error") { location.replace(`#/v/${enc(vaults[0].id)}`); return h("div"); }
  return h("div", {}, pageHead("vault", "Vaults"),
    h("div", { class: "grid" }, vaults.map((v) => h("a", { class: "tile", href: `#/v/${enc(v.id)}` },
      h("span", { class: "name" }, icon("vault"), v.label), h("span", { class: v.kind === "error" ? "sub err" : "sub" }, v.location)))));
}

// New bundle <env>--<group> with its first key (only when the vault config enables it for the user's role).
const NAME_PART = /^[A-Za-z0-9_]+(-[A-Za-z0-9_]+)*$/;
function newBundleFlow(vid, envNames, env) {
  const list = h("datalist", { id: "env-list" }, envNames.map((e) => h("option", { value: e })));
  const preview = h("code", {}, "<env>--<group>");
  const name = () => `${$("#dlg [name=env]").value.trim()}--${$("#dlg [name=group]").value.trim()}`;
  const upd = () => (preview.textContent = name());
  modal("New bundle", [
    { node: h("label", {}, "Environment", h("input", { name: "env", class: "full", list: "env-list", value: env || "", autocomplete: "off",
      spellcheck: "false", placeholder: envNames[0] || "e.g. qa1", oninput: upd }), list) },
    { node: h("label", {}, "Group", h("input", { name: "group", class: "full", autocomplete: "off", spellcheck: "false",
      placeholder: "e.g. backend", oninput: upd })) },
    { node: h("p", { class: "muted" }, "Bundle name: ", preview) },
    { name: "key", label: "First key", placeholder: "my-secret__DB_PASSWORD" },
    { name: "value", label: "Value (hidden while typing)", type: "textarea", masked: true },
    { node: h("label", { class: "inline" }, h("input", { type: "checkbox", onchange: (e) => $("#dlg textarea").classList.toggle("masked", !e.target.checked) }), " show while typing") },
    { name: "file", label: "…or upload a file (certificates, JSON)", type: "file" },
    { node: h("p", { class: "muted" }, "Created in the vault as version 1. Add more keys on the next page.") },
  ], "Create bundle", async (v) => {
    const e = v.env.trim(), g = v.group.trim(), k = v.key.trim();
    if (!NAME_PART.test(e) || !NAME_PART.test(g)) throw new Error("environment and group: letters, digits, _ and single - only");
    if (!k) throw new Error("first key name required");
    if (!v.value && !v.file) throw new Error("enter a value or choose a file");
    const f = new FormData();
    f.append("bundle", `${e}--${g}`); f.append("key", k);
    if (v.file) f.append("file", v.file); else f.append("value", v.value);
    const r = await api("POST", `/api/vaults/${enc(vid)}/bundles`, f);
    closeModal(); toast(`Created ${r.bundle} (version ${r.version})`);
    location.hash = `#/v/${enc(vid)}/b/${enc(r.bundle)}`;
  });
  upd();
}

async function viewBundles(vid, q) {
  const [vaults, bundles] = await Promise.all([api("GET", "/api/vaults"), api("GET", `/api/vaults/${enc(vid)}/bundles`)]);
  const v = vaults.find((x) => x.id === vid);
  const envs = {};
  for (const b of bundles) (envs[envOf(b.name)] ||= []).push(b);
  for (const e in envs) envs[e].sort((a, b) => a.name.localeCompare(b.name));
  const envNames = Object.keys(envs).sort();
  const storeKey = `usm:env:${vid}`;
  let active = q.get("env");
  if (active == null) { try { active = localStorage.getItem(storeKey) || ""; } catch { active = ""; } }
  if (active && !envs[active]) active = "";
  let sel = 0, rows = [];
  const canCreate = v?.create_role && can(v.create_role);
  const canDeleteEnv = (e) => e && e !== "other" && can("admin") && v?.bundle_delete && !isProdEnv(e);
  const deleteEnv = (e) => modal(`Delete environment ${e}?`, [
      { node: h("p", {}, `${envs[e].length > 1 ? `Removes all ${envs[e].length} bundles` : "Removes the only bundle"} of ${e} from the vault. Only possible when every bundle has no keys - otherwise nothing is deleted.`) },
      { name: "reason", label: "Why are you deleting it?", placeholder: "e.g. test environment no longer used" },
      { name: "confirm", label: "Type the environment name to confirm", placeholder: e }],
    "Delete environment", async (x) => {
      const r = await api("POST", `/api/vaults/${enc(vid)}/envs/${enc(e)}/delete`, { confirm: x.confirm.trim(), reason: x.reason.trim() });
      closeModal(); toast(`Deleted environment ${e} (${r.deleted.length} bundle${r.deleted.length > 1 ? "s" : ""}).`);
      try { localStorage.setItem(storeKey, ""); } catch { /* storage blocked */ }
      history.replaceState(null, "", `#/v/${enc(vid)}`); route();
    }, { danger: true });
  const newBtn = (cls) => btn({ class: cls, onclick: () => newBundleFlow(vid, envNames, active) }, "plus", "New bundle");

  const search = h("input", { class: "search", type: "search", value: q.get("q") || "", autocomplete: "off", spellcheck: "false",
    placeholder: `Search ${bundles.length} bundles in ${envNames.length} environments`, "aria-label": "Search bundles" });
  const bar = h("div", { class: "searchbar" }, search,
    h("span", { class: "keys k-idle" }, h("kbd", {}, "/")),
    h("span", { class: "keys k-nav" }, h("kbd", {}, "↑"), h("kbd", {}, "↓"), h("kbd", {}, "Enter")));
  const rail = h("nav", { class: "env-rail", "aria-label": "Environments" });
  const head = h("div", { class: "list-head" });
  const list = h("div", { class: "blist" });

  // Sort (column headers with arrows) and view (cards | list with details), both remembered.
  const st = sortState("usm:sort:bundles", ["name", "env", "created", "modified"]);
  const viewKey = "usm:view:bundles";
  let mode = "grid";
  try { mode = localStorage.getItem(viewKey) === "list" ? "list" : "grid"; } catch { /* storage blocked: cards */ }
  let timesPending = bundles.some((b) => !b.updated);                 // GCP: last-modified arrives a moment later
  const rerender = () => { sel = 0; render(); };
  const get = (b, k) => (k === "name" ? groupOf(b.name) : k === "env" ? envOf(b.name) : ms(k === "created" ? b.created : b.updated));
  const cmp = () => cmpBy(st, get, (b) => b.name);
  const modOf = (b) => (timesPending && !b.updated ? undefined : b.updated);
  const terms = () => search.value.toLowerCase().split(/\s+/).filter(Boolean);
  const hits = (e, t) => envs[e].filter((b) => t.every((x) => b.name.toLowerCase().includes(x))).sort(cmp());
  const choose = (e) => {
    active = e; sel = 0;
    try { localStorage.setItem(storeKey, e); } catch { /* storage blocked: selection just isn't remembered */ }
    history.replaceState(null, "", `#/v/${enc(vid)}` + (e ? `?env=${enc(e)}` : ""));
    render();
  };
  const railItem = (e, label, n) => h("button", { type: "button", "aria-current": active === e ? "true" : false,
    class: `rail-item ${e ? envClass(e) : "all"}` + (active === e ? " on" : "") + (n ? "" : " zero"), onclick: () => choose(e) },
    h("span", { class: "dot" }), h("span", { class: "lbl" }, label), h("span", { class: "n" }, String(n)));
  const row = (e, b, line) => {
    const g = groupOf(b.name), parts = g.split("-");
    const cut = parts.findIndex((_, i) => i > 0 && envs[e].some((x) => groupOf(x.name) === parts.slice(0, i).join("-")));
    const base = cut > 0 ? parts.slice(0, cut).join("-") : g;
    const tags = base === g ? [] : g.slice(base.length + 1).split("-");
    const href = `#/v/${enc(vid)}/b/${enc(b.name)}`;
    const ident = [h("span", { class: "bicon" }, icon(/(^|-)certs?$/.test(g) ? "shield" : "box")),
      h("span", { class: "bmain" }, h("span", { class: "bname" }, base, ...tags.map((t) => h("span", { class: "tag" }, t))),
        h("code", { class: "bfull" }, b.name))];
    return h("div", { class: `brow ${envClass(e)}` + (line ? " line" : "") },
      line ? h("a", { class: "blink", href }, h("span", { class: "bcell" }, ...ident), h("span", { class: "ecell" }, envBadge(e)),
          timeCell("bcrt", "Created", b.created, true, true), timeCell("bmod", "Last modified", modOf(b), true, true))
        : h("a", { class: "blink", href, title: b.created ? `Created ${fmt(b.created)}` : false }, ...ident,
          timeCell("bmod", "Last modified", modOf(b)), h("span", { class: "chev" }, icon("chevron"))),
      menu(`Actions for ${b.name}`, [
        { label: "Open", icon: "box", href },
        can("editor") && { label: "Add key", icon: "plus", href: `${href}?add=1` },
        { label: "Versions", icon: "history", href: `${href}/versions` },
        can("admin") && v?.can_rename_bundles && e !== "other" && !isProdEnv(e) && { label: "Rename bundle", icon: "rename",
          onclick: () => renameBundleFlow(vid, b.name, route) },
        can("admin") && v?.can_delete_bundles && !isProdEnv(e) && { label: "Delete bundle", icon: "trash", danger: true,
          onclick: () => deleteBundleFlow(vid, b.name, route) }]));
  };
  const highlight = () => rows.forEach((r, i) => r.classList.toggle("sel", i === sel && document.activeElement === search));
  const viewBtn = (m, ic, label) => h("button", { type: "button", class: "icon-btn" + (mode === m ? " on" : ""), title: label,
    "aria-label": label, "aria-pressed": String(mode === m), "data-view": m,
    onclick: () => { mode = m; try { localStorage.setItem(viewKey, m); } catch { /* not remembered */ } rerender(); } }, icon(ic));

  const render = () => {
    const t = terms();
    const total = envNames.reduce((n, e) => n + hits(e, t).length, 0);
    rail.replaceChildren(h("div", { class: "rail-title" }, "Environments"), railItem("", "All environments", total),
      ...envNames.map((e) => railItem(e, e, hits(e, t).length)));
    const groups = (active ? [active] : envNames).map((e) => [e, hits(e, t)]).filter(([, bs]) => bs.length);
    rows = [];
    const keep = (r) => (rows.push(r), r);
    if (mode === "list") {                                             // one table, sorted across environments
      const all = groups.flatMap(([e, bs]) => bs.map((b) => [e, b])).sort(([, a], [, b]) => cmp()(a, b));
      list.replaceChildren(...(all.length ? [h("div", { class: "btable" },
        h("div", { class: "bhead" }, sortHead(st, "name", "Name", rerender), sortHead(st, "env", "Environment", rerender),
          sortHead(st, "created", "Created", rerender), sortHead(st, "modified", "Last modified", rerender), h("span")),
        all.map(([e, b]) => keep(row(e, b, true))))] : []));
    } else {                                                           // cards grouped by environment
      groups.sort(([ea, a], [eb, b]) => (st.key === "name" || st.key === "env" ? (st.key === "env" && st.dir === "desc" ? eb.localeCompare(ea) : ea.localeCompare(eb))
        : cmp()(a[0], b[0])));                                         // dates: the env with the newest (or oldest) bundle first
      list.replaceChildren(...groups.map(([e, bs]) => h("section", { class: "bgroup" },
        active ? "" : h("h3", {}, envBadge(e), h("span", { class: "gcount" }, String(bs.length))),
        h("div", { class: "brows" }, bs.map((b) => keep(row(e, b, false)))))));
    }
    if (!groups.length) {
      const box = empty("search", t.length ? `No bundles match "${search.value.trim()}"${active ? ` in ${active}` : ""}.` : "No bundles here.");
      if (!t.length && canCreate) box.append(newBtn(""));
      if (active && total) box.append(h("button", { type: "button", class: "secondary", onclick: () => choose("") }, `Show ${total} match${total > 1 ? "es" : ""} in all environments`));
      list.append(box);
    }
    head.replaceChildren(active ? envBadge(active) : h("b", {}, "All environments"),
      h("span", { class: "muted" }, `${rows.length} bundle${rows.length === 1 ? "" : "s"}${t.length ? " match" : ""}`),
      h("span", { class: "spacer" }),
      mode === "grid" ? h("span", { class: "sorts" }, sortHead(st, "name", "Name", rerender), sortHead(st, "created", "Created", rerender),
        sortHead(st, "modified", "Last modified", rerender)) : "",
      h("span", { class: "seg", role: "group", "aria-label": "View" }, viewBtn("grid", "grid", "Cards"), viewBtn("list", "list", "List with details")),
      canDeleteEnv(active) ? btn({ class: "ghost danger sm", onclick: () => deleteEnv(active) }, "trash", "Delete environment") : "");
    sel = Math.max(0, Math.min(sel, rows.length - 1));
    highlight();
  };

  search.addEventListener("input", () => { sel = 0; render(); });
  search.addEventListener("focus", highlight);
  search.addEventListener("blur", () => setTimeout(highlight, 0));
  search.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
      ev.preventDefault();
      sel = Math.max(0, Math.min(rows.length - 1, sel + (ev.key === "ArrowDown" ? 1 : -1)));
      highlight(); rows[sel]?.scrollIntoView({ block: "nearest" });
    } else if (ev.key === "Enter" && rows[sel]) {
      ev.preventDefault(); location.hash = rows[sel].querySelector("a.blink").getAttribute("href");
    } else if (ev.key === "Escape" && search.value) {
      search.value = ""; render();
    }
  });
  render();
  // Some vaults (GCP) list bundles without a time: fetch them after the page is shown, then re-sort.
  if (timesPending) {
    api("GET", `/api/vaults/${enc(vid)}/bundle-times`).then((times) => {
      if (!list.isConnected) return;                                  // user already left the page
      for (const b of bundles) b.updated = times[b.name] ?? b.updated;
      timesPending = false; render();
    }).catch((x) => { timesPending = false; render(); toast(`Last-modified times not available: ${x.message}`, true); });
  }

  return h("div", {},
    crumbs({ label: "Vaults", href: "#/" }, { label: v?.label || vid }),
    canCreate ? (() => { const hd = pageHead("vault", v?.label || vid); hd.append(h("span", { class: "spacer" }), newBtn("")); return hd; })() : pageHead("vault", v?.label || vid),
    h("div", { class: "meta" }, v?.location ? h("span", { class: "muted" }, v.location) : "",
      h("span", { class: "pill primary" }, `${bundles.length} bundles`), h("span", { class: "pill" }, `${envNames.length} environments`),
      h("span", { class: "pill" }, `role: ${ME.role}`)),
    bar,
    h("div", { class: "explorer" }, rail, h("div", { class: "explorer-main" }, head, list)));
}

function revealFlow(vid, bundle, key) {
  const secs = ME.reveal_seconds || 30;
  modal(`View ${key}`, [
    { node: h("p", { class: "note" }, "Every view is recorded in the audit log with your reason.") },
    { name: "reason", label: "Why do you need to see it?", placeholder: "e.g. BP-123 checking DB connection" }],
    "Reveal", async (v, body) => {
      const r = await api("POST", `/api/vaults/${enc(vid)}/bundles/${enc(bundle)}/keys/${enc(key)}/reveal`, { reason: v.reason.trim() });
      let shown = false, left = r.seconds || secs, value = r.value;
      const code = h("code", {}, "•".repeat(Math.min(Math.max(value.length, 8), 24)));
      const toggle = btn({ type: "button", class: "ghost sm", onclick: () => {
        shown = !shown; code.textContent = shown ? value : "•".repeat(Math.min(Math.max(value.length, 8), 24));
        toggle.replaceChildren(icon(shown ? "eyeoff" : "eye"), shown ? "Hide" : "Show");
      } }, "eye", "Show");
      const copy = btn({ type: "button", class: "secondary sm", onclick: async () => {
        try { await navigator.clipboard.writeText(value); toast("Copied - clear your clipboard when done."); } catch { toast("Copy failed - use Show and copy manually", true); }
      } }, "copy", "Copy");
      const fill = h("div"), timer = h("span", { class: "muted" }, `hides in ${left}s`);
      body.replaceChildren(h("p", { class: "muted" }, `Version ${r.version} · masked by default`),
        h("div", { class: "secretbox" }, code, toggle, copy), h("div", { class: "bar" }, fill), h("div", { class: "inline" }, timer));
      $("#dlg-ok").hidden = true; $("#dlg-cancel").textContent = "Close";
      requestAnimationFrame(() => fill.style.setProperty("width", "100%"));
      const t = setInterval(() => {
        left -= 1; timer.textContent = `hides in ${left}s`; fill.style.setProperty("width", `${(left / (r.seconds || secs)) * 100}%`);
        if (left <= 0) closeModal();
      }, 1000);
      $("#dlg").addEventListener("cleanup", () => { clearInterval(t); value = ""; }, { once: true });
    });
}

// ---- key groups: <group>__<name>; group "" = keys without a prefix -------------------------------------------
const groupLabel = (g) => g || "(no prefix)";
const shortName = (k, g) => (g ? k.slice(g.length + 2) : k);
const mask = (v) => "•".repeat(Math.min(Math.max(v.length, 8), 24));
const envLine = (k, v) => `${k}=${/^[A-Za-z0-9_.\/:@+-]*$/.test(v) ? v : JSON.stringify(v)}`;

function revealGroupFlow(vid, bundle, group) {
  const secs = ME.reveal_seconds || 30;
  modal(`View all values in ${groupLabel(group)}`, [
    { node: h("p", { class: "note" }, "Every value in this group is shown. The view is recorded in the audit log with your reason and the key names.") },
    { name: "reason", label: "Why do you need to see them?", placeholder: "e.g. TICKET-123 comparing DB settings" }],
    "Reveal all", async (v, body) => {
      const r = await api("POST", `/api/vaults/${enc(vid)}/bundles/${enc(bundle)}/group/reveal`, { group, reason: v.reason.trim() });
      let values = r.values, shown = false, left = r.seconds || secs;
      const cells = Object.keys(values).map((k) => [k, h("code", { class: "gval" }, mask(values[k]))]);
      const toggle = btn({ type: "button", class: "ghost sm", onclick: () => {
        shown = !shown;
        for (const [k, c] of cells) c.textContent = shown ? values[k] : mask(values[k]);
        toggle.replaceChildren(icon(shown ? "eyeoff" : "eye"), shown ? "Hide all" : "Show all");
      } }, "eye", "Show all");
      const copy = (label, text) => btn({ type: "button", class: "secondary sm", onclick: async () => {
        try { await navigator.clipboard.writeText(text()); toast(`Copied as ${label} - clear your clipboard when done.`); } catch { toast("Copy failed - use Show all and copy manually", true); }
      } }, "copy", label);
      const fill = h("div"), timer = h("span", { class: "muted" }, `hides in ${left}s`);
      body.replaceChildren(
        h("div", { class: "gtools" }, h("span", { class: "muted" }, `${cells.length} keys · version ${r.version} · masked by default`), h("span", { class: "spacer" }),
          toggle, copy(".env", () => Object.entries(values).map(([k, x]) => envLine(shortName(k, group), x)).join("\n") + "\n"),
          copy("JSON", () => JSON.stringify(values, null, 2))),
        h("div", { class: "glist" }, cells.map(([k, c]) => h("div", { class: "grow" }, h("code", { class: "gkey", title: k }, shortName(k, group)), c))),
        h("div", { class: "bar" }, fill), h("div", { class: "inline" }, timer));
      $("#dlg").classList.add("wide");
      $("#dlg-ok").hidden = true; $("#dlg-cancel").textContent = "Close";
      requestAnimationFrame(() => fill.style.setProperty("width", "100%"));
      const t = setInterval(() => {
        left -= 1; timer.textContent = `hides in ${left}s`; fill.style.setProperty("width", `${(left / (r.seconds || secs)) * 100}%`);
        if (left <= 0) closeModal();
      }, 1000);
      $("#dlg").addEventListener("cleanup", () => { clearInterval(t); values = {}; }, { once: true });
    });
}

function editGroupFlow(vid, bundle, group, b) {
  const keys = b.keys.filter((k) => { const i = k.indexOf("__"); return (i > 0 ? k.slice(0, i) : "") === group; });
  const show = h("input", { type: "checkbox" });
  const field = (ph) => h("textarea", { class: "gin masked", rows: "1", autocomplete: "off", spellcheck: "false", placeholder: ph });
  const rows = keys.map((k) => ({ key: () => k, val: field("unchanged") }));
  for (const r of rows) r.node = h("div", { class: "erow" }, h("code", { class: "gkey", title: r.key() }, shortName(r.key(), group)), r.val);
  const list = h("div", { class: "glist edit" }, rows.map((r) => r.node));
  const addRow = () => {
    const name = h("input", { class: "gname", placeholder: "NEW_KEY", autocomplete: "off", spellcheck: "false" });
    const r = { key: () => (group ? `${group}__${name.value.trim()}` : name.value.trim()), val: field("value"), isNew: true, name };
    if (show.checked) r.val.classList.remove("masked");
    r.node = h("div", { class: "erow new" }, h("span", { class: "gkey" }, group ? h("code", { class: "pfx" }, `${group}__`) : "", name), r.val);
    rows.push(r); list.append(r.node); name.focus();
  };
  show.addEventListener("change", () => list.querySelectorAll("textarea").forEach((t) => t.classList.toggle("masked", !show.checked)));
  modal(`Edit values in ${groupLabel(group)}`, [
    { node: h("p", { class: "muted" }, `Fill only the values you want to change; empty fields keep their current value. Everything is saved as ONE new version of ${bundle}.`) },
    { node: h("div", { class: "gtools" }, h("label", { class: "inline" }, show, " show while typing"), h("span", { class: "spacer" }),
      btn({ type: "button", class: "secondary sm", onclick: addRow }, "plus", "Add key to group")) },
    { node: list }],
    "Save as new version", async () => {
      const values = {};
      for (const r of rows) {
        const k = r.key(), v = r.val.value;
        if (r.isNew && !r.name.value.trim()) { if (v) throw new Error("a new key needs a name"); continue; }
        if (r.isNew && !v) throw new Error(`enter a value for ${k}`);
        if (!v) continue;
        if (values[k] !== undefined || (r.isNew && b.keys.includes(k))) throw new Error(`${k} already exists - change it in its own row`);
        values[k] = v;
      }
      if (!Object.keys(values).length) throw new Error("nothing to save - fill at least one value");
      const x = await api("POST", `/api/vaults/${enc(vid)}/bundles/${enc(bundle)}/group/update`, { group, values, expect_version: b.version });
      closeModal();
      toast(`Saved: ${x.changed.length} changed, ${x.added.length} added → version ${x.version}`); route();
    });
  $("#dlg").classList.add("wide");
  $("#dlg").addEventListener("cleanup", () => rows.forEach((r) => (r.val.value = "")), { once: true });
}

function renameGroupFlow(vid, bundle, group, n, b) {
  modal(`Rename group ${group}`, [
    { node: h("p", { class: "alert" }, icon("alert"), h("span", {}, RENAME_WARN)) },
    { node: h("p", { class: "muted" }, `All ${n} key${n > 1 ? "s" : ""} ${group}__* become <new>__* with the same values, saved as ONE new version of ${bundle}. Refused if any new name already exists.`) },
    { name: "new_group", label: "New group name", value: group },
    { name: "reason", label: "Why are you renaming it?", placeholder: "e.g. TICKET-123 service renamed" }],
    "Rename group", async (v) => {
      const x = await api("POST", `/api/vaults/${enc(vid)}/bundles/${enc(bundle)}/group/rename`,
        { group, new_group: v.new_group.trim(), reason: v.reason.trim(), expect_version: b.version });
      closeModal(); toast(`Renamed ${Object.keys(x.renamed).length} keys ${group}__* → ${v.new_group.trim()}__* → version ${x.version}`); route();
    }, { danger: true });
}

function deleteGroupFlow(vid, bundle, group, n, b) {
  modal(`Delete group ${groupLabel(group)}?`, [
    { node: h("p", { class: "alert" }, icon("alert"), h("span", {}, `All ${n} key${n > 1 ? "s" : ""} of this group are removed from ${bundle}. Workloads that read them fail on the next sync.`)) },
    { node: h("p", { class: "muted" }, "Saved as a new version: the previous version stays in Versions and can be restored.") },
    { name: "confirm", label: group ? "Type the group name to confirm" : "Type the bundle name to confirm", placeholder: group || bundle }],
    "Delete group", async (v) => {
      const x = await api("POST", `/api/vaults/${enc(vid)}/bundles/${enc(bundle)}/group/delete`, { group, confirm: v.confirm.trim(), expect_version: b.version });
      closeModal(); toast(`Deleted ${x.removed.length} keys of ${groupLabel(group)} → version ${x.version}`); route();
    }, { danger: true });
}

async function viewBundle(vid, bundle, q) {
  const [b, vaults] = await Promise.all([api("GET", `/api/vaults/${enc(vid)}/bundles/${enc(bundle)}`), api("GET", "/api/vaults")]);
  const base = `/api/vaults/${enc(vid)}/bundles/${enc(bundle)}`;
  const env = envOf(bundle);
  const canRename = can(isProdEnv(env) ? "admin" : "editor");

  const setValue = (key, mode) => modal(mode === "create" ? `Add key to ${bundle}` : `Update ${key}`, [
      ...(mode === "create" ? [{ name: "key", label: "Key name", placeholder: "my-secret__DB_PASSWORD" }] : []),
      { name: "value", label: "New value (hidden while typing)", type: "textarea", masked: true },
      { node: h("label", { class: "inline" }, h("input", { type: "checkbox", onchange: (e) => $("#dlg textarea").classList.toggle("masked", !e.target.checked) }), " show while typing") },
      { name: "file", label: "…or upload a file (certificates, JSON)", type: "file" },
      { node: h("p", { class: "muted" }, "Saved as a new vault version. Workloads pick it up after the secret sync and a restart.") },
    ], mode === "create" ? "Add key" : "Save", async (v) => {
      const k = mode === "create" ? v.key.trim() : key;
      if (!k) throw new Error("key name required");
      if (!v.value && !v.file) throw new Error("enter a value or choose a file");
      const f = new FormData();
      f.append("mode", mode); f.append("expect_version", b.version);
      if (v.file) f.append("file", v.file); else f.append("value", v.value);
      const r = await api("PUT", `${base}/keys/${enc(k)}`, f);
      closeModal(); toast(`${mode === "create" ? "Added" : "Updated"} ${k} → version ${r.version}`); route();
    });

  const del = (key) => modal(`Delete ${key}?`, [
      { node: h("p", {}, "Workloads that still reference this key will fail to sync. The previous version stays in the history.") },
      { name: "confirm", label: "Type the key name to confirm" }], "Delete key", async (v) => {
      const r = await api("POST", `${base}/keys/${enc(key)}/delete`, { confirm: v.confirm.trim(), expect_version: b.version });
      closeModal(); toast(`Deleted ${key} → version ${r.version}`); route();
    }, { danger: true });

  const rename = (key) => modal(`Rename ${key}`, [
      { node: h("p", { class: "alert" }, icon("alert"), h("span", {}, RENAME_WARN)) },
      { node: h("p", { class: "muted" }, "Same value under the new name, saved as a new version. The previous version stays in the history.") },
      { name: "new_key", label: "New key name", value: key },
      { name: "reason", label: "Why are you renaming it?", placeholder: "e.g. TICKET-123 align with app config" }], "Rename key", async (v) => {
      const r = await api("POST", `${base}/keys/${enc(key)}/rename`, { new_key: v.new_key.trim(), reason: v.reason.trim(), expect_version: b.version });
      closeModal(); toast(`Renamed ${key} → ${r.key} → version ${r.version}`); route();
    }, { danger: true });

  const filter = searchBox("Filter keys…");
  const list = h("div");
  let times = null;                                    // {key: {created, created_exact, modified, modified_exact}} once loaded
  const tOf = (k, col) => (times ? times[k]?.[col] ?? null : undefined);
  const exactOf = (k, col) => times?.[k]?.[`${col}_exact`] !== false;
  const st = sortState("usm:sort:keys", ["name", "created", "modified"]);
  const get = ([full], k) => (k === "name" ? full : ms(tOf(full, k)));
  const render = () => {
    const f = filter.value.toLowerCase(), groups = {};
    for (const k of b.keys.filter((k) => k.toLowerCase().includes(f))) {
      const i = k.indexOf("__"), [sec, name] = i > 0 ? [k.slice(0, i), k.slice(i + 2)] : ["", k];
      (groups[sec] ||= []).push([k, name]);
    }
    const cmp = cmpBy(st, get, ([full]) => full);
    const entries = Object.entries(groups);
    for (const [, ks] of entries) ks.sort(cmp);
    entries.sort(([ga, a], [gb, b2]) => (st.key === "name" ? (st.dir === "asc" ? ga.localeCompare(gb) : gb.localeCompare(ga))
      : cmp(a[0], b2[0])));                                            // dates: the group whose first key comes first
    list.replaceChildren(...(entries.length ? [h("div", { class: "card ktable" },
      h("div", { class: "khead" }, sortHead(st, "name", "Name", render), sortHead(st, "created", "Created", render),
        sortHead(st, "modified", "Last modified", render), h("span"), h("span")),
      entries.flatMap(([sec, ks]) => [
        h("div", { class: "secret-head" }, icon("key"), h("code", {}, groupLabel(sec)), h("span", { class: "pill count" }, `${ks.length} key${ks.length > 1 ? "s" : ""}`),
          menu(`Actions for group ${groupLabel(sec)}`, [
            ME.can_reveal && { label: "View values", icon: "eye", onclick: () => revealGroupFlow(vid, bundle, sec) },
            can("editor") && { label: "Edit values", icon: "edit", onclick: () => editGroupFlow(vid, bundle, sec, b) },
            canRename && sec && { label: "Rename group", icon: "rename", onclick: () => renameGroupFlow(vid, bundle, sec, ks.length, b) },
            can("admin") && { label: "Delete group", icon: "trash", danger: true, onclick: () => deleteGroupFlow(vid, bundle, sec, ks.length, b) }])),
        ...ks.map(([full, name]) => h("div", { class: "krow" },
          h("div", { class: "kname" }, h("code", { title: full }, name)),
          timeCell("kcrt", "Created", tOf(full, "created"), exactOf(full, "created")),
          timeCell("kmod", "Last modified", tOf(full, "modified"), exactOf(full, "modified")),
          h("span", { class: "dots" }, "••••••••"),
          h("div", { class: "acts" },
            ME.can_reveal ? btn({ class: "ghost sm", onclick: () => revealFlow(vid, bundle, full) }, "eye", "View") : "",
            can("editor") ? btn({ class: "ghost sm", onclick: () => setValue(full, "update") }, "edit", "Update") : "",
            canRename ? btn({ class: "ghost sm", onclick: () => rename(full) }, "rename", "Rename") : "",
            can("admin") ? btn({ class: "ghost danger sm", onclick: () => del(full) }, "trash", "Delete") : "")))]))] : []));
    if (!list.children.length) list.append(empty(b.keys.length ? "search" : "inbox", b.keys.length ? "No keys match." : "This bundle has no keys yet."));
  };
  filter.addEventListener("input", render); render();
  // Key times come from the version history (slower on a first visit): load them after the page is shown.
  if (b.keys.length) {
    api("GET", `${base}/key-times`).then((r) => {
      if (!list.isConnected) return;                                  // user already left the page
      if (r.version !== b.version) { times = {}; toast("This bundle changed meanwhile - reload to see its key dates.", true); }
      else times = r.keys;
      render();
    }).catch((x) => { times = {}; render(); toast(`Key dates not available: ${x.message}`, true); });
  }

  const delMode = vaults.find((x) => x.id === vid)?.bundle_delete;
  const canDeleteBundle = can("admin") && !isProdEnv(env) && (delMode === "full" || (delMode === "empty" && !b.keys.length));
  const page = h("div", {},
    crumbs({ label: "Vaults", href: "#/" }, { label: vid, href: `#/v/${enc(vid)}` }, { label: bundle }),
    h("div", { class: "page-head" }, envBadge(env), h("h2", {}, h("code", {}, bundle))),
    h("div", { class: "meta" }, h("span", { class: "pill primary" }, `version ${b.version}`), h("span", { class: "pill" }, `${b.keys.length} keys`),
      h("span", { class: "pill warn" }, icon("lock"), "values hidden")),
    h("div", { class: "toolbar" }, filter, h("span", { class: "spacer" }),
      h("a", { href: `#/v/${enc(vid)}/b/${enc(bundle)}/versions` }, btn({ class: "secondary" }, "history", "Versions")),
      can("editor") ? btn({ onclick: () => setValue(null, "create") }, "plus", "Add key") : "",
      canDeleteBundle ? btn({ class: "ghost danger", onclick: () => deleteBundleFlow(vid, bundle, () => (location.hash = `#/v/${enc(vid)}`), !b.keys.length) }, "trash", "Delete bundle") : ""),
    list);
  if (q.get("add") === "1" && can("editor")) {
    history.replaceState(null, "", `#/v/${enc(vid)}/b/${enc(bundle)}`);
    setTimeout(() => setValue(null, "create"), 0);
  }
  return page;
}

async function viewVersions(vid, bundle) {
  const base = `/api/vaults/${enc(vid)}/bundles/${enc(bundle)}`;
  const [vers, vaults] = await Promise.all([api("GET", `${base}/versions`), api("GET", "/api/vaults")]);
  const canDestroy = can("admin") && vaults.find((x) => x.id === vid)?.can_destroy_versions;
  const currentId = vers.find((v) => v.state === "enabled")?.id;    // what workloads read ("latest")
  const destroy = (v) => modal(`Delete version ${v.id} permanently?`, [
      { node: h("p", {}, "This old version is destroyed in the vault and can never be restored. The current version is not affected.") },
      { name: "confirm", label: "Type the version number to confirm" }], "Delete permanently", async (x) => {
      await api("POST", `${base}/versions/${enc(v.id)}/destroy`, { confirm: x.confirm.trim() });
      closeModal(); toast(`Version ${v.id} deleted.`); route();
    }, { danger: true });
  const stateBadge = (s) => h("span", { class: "pill " + ({ enabled: "ok", destroyed: "err" }[s] || "") }, s);
  const rows = vers.map((v) => {
    const isCurrent = v.id === currentId, alive = v.state !== "destroyed";
    const diffCell = h("td", {}, !alive ? h("span", { class: "muted" }, "—") : h("button", { class: "link", onclick: async () => {
      try {
        const d = await api("GET", `${base}/versions/${enc(v.id)}/diff`);
        const part = (cls, label, ks) => (ks.length ? h("span", { class: `diff ${cls}` }, `${label} ${ks.join(", ")}`) : "");
        const parts = [part("add", "+", d.added), part("del", "−", d.removed), part("chg", "~", d.changed)].filter(Boolean);
        diffCell.replaceChildren(...(parts.length ? parts : [h("span", { class: "muted" }, "no key changes")]));
      } catch (x) { toast(x.message, true); }
    } }, "what changed?"));
    return h("tr", {}, h("td", {}, h("code", {}, v.id), " ", isCurrent ? h("span", { class: "pill primary" }, "current") : ""),
      h("td", { title: fmt(v.created) }, ago(v.created)), h("td", {}, stateBadge(v.state)), diffCell,
      h("td", { class: "row-actions" },
        can("editor") && !isCurrent && v.state === "enabled" ? btn({ class: "secondary sm", onclick: () =>
          modal(`Restore version ${v.id}?`, [{ node: h("p", {}, "Its content becomes a new current version.") },
            { name: "confirm", label: "Type the version number to confirm" }], "Restore", async (x) => {
            const r = await api("POST", `${base}/versions/${enc(v.id)}/restore`, { confirm: x.confirm.trim() });
            closeModal(); toast(`Restored ${v.id} as version ${r.version}.`); route();
          }) }, "restore", "Restore") : "", " ",
        canDestroy && !isCurrent && alive ? btn({ class: "ghost danger sm", onclick: () => destroy(v) }, "trash", "Delete") : ""));
  });
  return h("div", {},
    crumbs({ label: "Vaults", href: "#/" }, { label: vid, href: `#/v/${enc(vid)}` }, { label: bundle, href: `#/v/${enc(vid)}/b/${enc(bundle)}` }, { label: "Versions" }),
    h("div", { class: "page-head" }, envBadge(envOf(bundle)), h("h2", {}, "Versions of ", h("code", {}, bundle))),
    h("p", { class: "muted" }, "The current version is what workloads read. It can never be deleted."),
    h("div", { class: "card" }, h("table", {}, h("tr", {}, ["Version", "Created", "State", "Keys", ""].map((t) => h("th", {}, t))), rows)));
}

const renamedTo = (r) => {
  const n = r.detail?.new_key || r.detail?.new_bundle || (r.detail?.new_group ? `${r.detail.new_group} (group)` : "");
  return n ? `→ ${n}` : "";
};

async function viewAudit() {
  const rows = await api("GET", "/api/audit?limit=500");
  const color = (a) => (/delete|destroy/.test(a) ? "err" : /reveal/.test(a) ? "warn" : /add|update|restore|rename|set_user/.test(a) ? "primary" : "");
  const filter = searchBox("Filter by user, action, bundle…");
  const tbody = h("tbody");
  const render = () => {
    const f = filter.value.toLowerCase();
    tbody.replaceChildren(h("tr", {}, ["Time", "User", "Action", "Result", "Bundle / key", "Versions", "Details"].map((t) => h("th", {}, t))),
      ...rows.filter((r) => JSON.stringify(r).toLowerCase().includes(f)).map((r) => h("tr", {},
        h("td", { title: fmt(r.ts) }, ago(r.ts)), h("td", {}, r.actor), h("td", {}, h("span", { class: `pill ${color(r.action)}` }, r.action)),
        h("td", {}, h("span", { class: "pill " + (r.ok ? "ok" : "err") }, r.ok ? "ok" : "failed")),
        h("td", {}, h("code", {}, [r.bundle, r.key || (r.detail?.group != null ? `${groupLabel(r.detail.group)} (group)` : "")].filter(Boolean).join(" / ") || r.detail?.target || (r.detail?.env ? `${r.detail.env} (environment)` : ""))),
        h("td", {}, r.from_version || r.to_version ? `${r.from_version || "?"} → ${r.to_version || "-"}` : ""),
        h("td", { class: "muted" }, [renamedTo(r), r.detail?.why ? `why: ${r.detail.why}` : "", r.ok ? "" : r.detail?.reason || ""].filter(Boolean).join(" · ")))));
    labelTables(tbody);
  };
  filter.addEventListener("input", render); render();
  return h("div", {}, crumbs({ label: "Audit log" }), pageHead("list", "Audit log"),
    h("p", { class: "muted" }, "Last 500 events. Secret values are never recorded."),
    h("div", { class: "toolbar" }, filter), h("div", { class: "card" }, h("table", {}, tbody)));
}

async function viewSettings() {
  const [s, gone] = await Promise.all([api("GET", "/api/settings/branding"), api("GET", "/api/deleted-bundles")]);
  let file = null, remove = false, preview = s.logo;
  const name = h("input", { class: "full", value: s.org_name || "", maxlength: "80", placeholder: "e.g. Acme Corp", autocomplete: "off" });
  const fileIn = h("input", { type: "file", accept: "image/png,image/jpeg,image/webp", class: "file-in" });
  const err = h("p", { class: "alert", hidden: true });
  const fail = (m) => { err.replaceChildren(icon("alert"), h("span", {}, m)); err.hidden = false; };
  const card = h("div", { class: "login-stack" });
  const slot = h("div", { class: "logo-slot" });
  const draw = () => {
    card.replaceChildren(orgBlock(preview, name.value.trim()),
      h("div", { class: "login-card" }, ...cardTop(), h("div", { class: "gbtn fake" }, "Sign in with Google")));
    slot.replaceChildren(preview ? h("img", { src: preview, alt: "Current logo" }) : h("span", { class: "mark" }, icon("lock")),
      h("div", { class: "slot-text" }, h("b", {}, preview ? (file ? file.name : "Current logo") : "No logo"),
        h("span", { class: "muted" }, "PNG, JPEG or WebP, up to 256 KB. A wide logo on a transparent background looks best.")),
      h("div", { class: "slot-acts" },
        btn({ type: "button", class: "secondary sm", onclick: () => fileIn.click() }, "upload", preview ? "Replace" : "Upload"),
        preview ? btn({ type: "button", class: "ghost danger sm", onclick: () => { file = null; remove = true; preview = null; fileIn.value = ""; draw(); } }, "trash", "Remove") : ""));
  };
  fileIn.addEventListener("change", () => {
    err.hidden = true;
    const f = fileIn.files[0];
    if (!f) return;
    if (!/^image\/(png|jpeg|webp)$/.test(f.type)) { fileIn.value = ""; return fail("Use a PNG, JPEG or WebP image. SVG is not allowed."); }
    if (f.size > 256 * 1024) { fileIn.value = ""; return fail("The logo must be 256 KB or smaller."); }
    const rd = new FileReader();
    rd.onload = () => { file = f; remove = false; preview = rd.result; draw(); };
    rd.readAsDataURL(f);
  });
  name.addEventListener("input", draw);
  const save = btn({ type: "button", onclick: async () => {
    err.hidden = true; save.disabled = true;
    const f = new FormData();
    f.append("org_name", name.value.trim());
    if (file) f.append("logo", file);
    if (remove) f.append("remove_logo", "true");
    try {
      ME.branding = await api("PUT", "/api/settings/branding", f);
      toast("Saved. The sign-in page now shows this branding."); route();
    } catch (x) { fail(x.message); save.disabled = false; }
  } }, "check", "Save branding");
  draw();
  return h("div", {}, crumbs({ label: "Settings" }), pageHead("settings", "Settings"),
    h("p", { class: "muted" }, "Only admins can change these settings. Every change is written to the audit log."),
    h("div", { class: "settings" },
      h("div", { class: "card" }, h("h3", {}, "Organization branding"),
        h("label", { class: "field" }, "Organization name", name),
        h("div", { class: "field" }, "Logo", slot, fileIn),
        err,
        h("div", { class: "form-foot" },
          s.updated_by ? h("span", { class: "muted" }, `Last changed by ${s.updated_by} · ${ago(s.updated_at)}`) : h("span"),
          save)),
      h("div", {}, h("h3", { class: "preview-title" }, "Sign-in page preview"), h("div", { class: "preview-wrap" }, card))),
    deletedBundles(gone));
}

function deletedBundles(rows) {
  const restore = (r) => modal(`Restore ${r.bundle}?`, [
      { node: h("p", {}, `The bundle is created again in vault ${r.vault} with the ${r.key_count} keys it had when it was deleted (from version ${r.from_version}).`) },
      { name: "confirm", label: "Type the full bundle name to confirm", placeholder: r.bundle }], "Restore bundle", async (v) => {
      const x = await api("POST", `/api/deleted-bundles/${enc(r.id)}/restore`, { confirm: v.confirm.trim() });
      closeModal(); toast(`Restored ${r.bundle} as version ${x.version}.`); route();
    });
  return h("div", { class: "card deleted" }, h("h3", {}, "Deleted bundles"),
    h("p", { class: "muted" }, "Bundles deleted from this console. Each keeps an encrypted copy of its last version that an admin can restore."),
    rows.length ? h("table", {}, h("tr", {}, ["Bundle", "Vault", "Keys", "Deleted", "Reason", "Status", ""].map((t) => h("th", {}, t))),
      rows.map((r) => h("tr", {},
        h("td", {}, envBadge(envOf(r.bundle)), " ", h("code", {}, r.bundle)), h("td", {}, r.vault), h("td", {}, String(r.key_count)),
        h("td", { title: fmt(r.deleted_at) }, `${ago(r.deleted_at)} · ${r.deleted_by}`), h("td", { class: "muted" }, r.reason || ""),
        h("td", { title: r.restored_at ? `${fmt(r.restored_at)} · ${r.restored_by}` : false },
          h("span", { class: "pill " + (r.status === "restored" ? "ok" : "err") }, r.status)),
        h("td", { class: "row-actions" }, r.status === "deleted" ? btn({ class: "secondary sm", onclick: () => restore(r) }, "restore", "Restore") : ""))))
      : empty("inbox", "No deleted bundles."));
}

async function viewUsers() {
  const users = await api("GET", "/api/users");
  const roleColor = { admin: "err", editor: "primary", viewer: "" };
  const edit = (u) => modal(u ? `Edit ${u.email}` : "Add user", [
      ...(u ? [] : [{ name: "email", label: "Google account email", type: "email" }]),
      { name: "role", label: "Role", type: "select", options: ROLES, value: u?.role || "viewer" },
      { node: h("p", { class: "muted" }, "viewer: sees key names · editor: adds/updates secrets · admin: also views, deletes, manages users and reads the audit log") },
      { name: "active", label: "Active", type: "checkbox", checked: u ? u.active : true }],
    "Save", async (v) => {
      await api("PUT", "/api/users", { email: u ? u.email : v.email, role: v.role, active: v.active });
      closeModal(); toast("Saved."); route();
    });
  const head = pageHead("users", "Users");
  head.append(h("span", { class: "spacer" }), btn({ onclick: () => edit(null) }, "plus", "Add user"));
  return h("div", {}, crumbs({ label: "Users" }), head,
    h("div", { class: "stats" }, ROLES.map((r) => h("div", { class: "stat" }, h("b", {}, String(users.filter((u) => u.role === r && u.active).length)), h("span", {}, `${r}s`)))),
    h("div", { class: "card" }, h("table", {},
      h("tr", {}, ["User", "Role", "Status", "Last login", "Added by", ""].map((t) => h("th", {}, t))),
      users.map((u) => h("tr", {},
        h("td", {}, h("span", { class: "inline" }, h("span", { class: "avatar" }, initials(u.email)), u.email)),
        h("td", {}, h("span", { class: `pill ${roleColor[u.role]}` }, u.role)),
        h("td", {}, h("span", { class: "pill " + (u.active ? "ok" : "") }, u.active ? "active" : "disabled")),
        h("td", { title: fmt(u.last_login) }, u.last_login ? ago(u.last_login) : "never"), h("td", { class: "muted" }, u.created_by || ""),
        h("td", { class: "row-actions" }, btn({ class: "ghost sm", onclick: () => edit(u) }, "edit", "Edit")))))));
}

// Phone layout shows each row as a card: copy column headers onto cells (data-label).
function labelTables(root) {
  const tables = [...(root.matches?.("table, tbody") ? [root] : []), ...(root.querySelectorAll?.("table, tbody") || [])];
  for (const t of tables) {
    const heads = [...t.querySelectorAll("tr:first-child th")].map((th) => th.textContent);
    for (const tr of t.querySelectorAll("tr")) [...tr.children].forEach((td, i) => td.tagName === "TD" && heads[i] && td.setAttribute("data-label", heads[i]));
  }
}

// ---- router --------------------------------------------------------------------------------------------------
async function route() {
  const [path, qs] = (location.hash.slice(1) || "/").split("?");
  const q = new URLSearchParams(qs), p = path.split("/").filter(Boolean).map(decodeURIComponent);
  const view = $("#view");
  if (!ME.user && p[0] !== "login") { location.hash = "#/login"; return; }
  document.body.classList.toggle("login-page", p[0] === "login");
  $("#top").hidden = !ME.user;
  const vs = $("#vault-switch");
  if (!vs.hidden) vs.value = p[0] === "v" && [...vs.options].some((o) => o.value === p[1]) ? p[1] : "";
  const section = ["audit", "users", "settings"].includes(p[0]) ? p[0] : "vaults";
  document.querySelectorAll("[data-nav]").forEach((a) => a.classList.toggle("active", a.dataset.nav === section));
  view.replaceChildren(h("div", { class: "loading" }, h("div", { class: "spinner" })));
  try {
    let node;
    if (p[0] === "login") node = await viewLogin(q);
    else if (p[0] === "v" && p[2] === "b" && p[4] === "versions") node = await viewVersions(p[1], p[3]);
    else if (p[0] === "v" && p[2] === "b") node = await viewBundle(p[1], p[3], q);
    else if (p[0] === "v") node = await viewBundles(p[1], q);
    else if (p[0] === "audit" && can("admin")) node = await viewAudit();
    else if (p[0] === "users" && can("admin")) node = await viewUsers();
    else if (p[0] === "settings" && can("admin")) node = await viewSettings();
    else node = await viewVaults();
    labelTables(node);
    view.replaceChildren(node);
    window.scrollTo(0, 0);
  } catch (x) {
    view.replaceChildren(h("div", { class: "card" }, empty("alert", x.message)));
  }
}

async function boot() {
  ME = await api("GET", "/api/me");
  document.title = `Secret Manager · ${ME.banner}`;
  const kind = envKind(ME.banner);
  document.body.classList.toggle("env-prod", kind === "prod");
  $("#banner").textContent = ME.banner || "";
  $("#banner").className = `banner ${kind}`;
  $("#banner").hidden = !ME.banner;
  $("#who").textContent = ME.user || "";
  $("#role").textContent = ME.role || "";
  $("#avatar").textContent = initials(ME.user);
  document.querySelectorAll("[data-role]").forEach((a) => (a.hidden = !can(a.dataset.role)));
  await loadVaultSwitch();
  if (ME.user && location.hash.startsWith("#/login")) location.hash = "#/";
  route();
}

async function loadVaultSwitch() {
  const vs = $("#vault-switch");
  vs.hidden = true;
  if (!ME.user) return;
  let vaults = [];
  try { vaults = await api("GET", "/api/vaults"); } catch { return; }
  if (vaults.length < 2) return;
  vs.replaceChildren(h("option", { value: "", disabled: true, hidden: true }, "Select vault"),
    ...vaults.map((v) => h("option", { value: v.id, disabled: v.kind === "error" ? "" : null }, v.kind === "error" ? `${v.label} (unavailable)` : v.label)));
  vs.hidden = false;
  $("#banner").hidden = true;
}

$("#vault-switch").addEventListener("change", (e) => {
  location.hash = e.target.value ? `#/v/${enc(e.target.value)}` : "#/";
});

document.addEventListener("keydown", (e) => {
  if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName) && !$("#dlg").open) {
    const s = $("input.search"); if (s) { e.preventDefault(); s.focus(); }
  }
});
document.querySelectorAll("[data-icon]").forEach((el) => el.prepend(icon(el.dataset.icon)));
$("#logout").addEventListener("click", async () => { await api("POST", "/auth/logout"); ME = null; await boot(); });
window.addEventListener("hashchange", route);
boot();
