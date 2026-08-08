"use strict";
// junos4noob frontend — vanilla JS, no framework, no build step, no
// third-party script (consistent with the CSP set by main.go). Anything
// coming from the uploaded inventory or from the API is inserted via
// textContent, never innerHTML.

// ----------------------------- Theme (dark / cream light) -------------------
// Preference kept in localStorage — fine here since this is a real page
// the browser keeps open across visits, not a sandboxed chat artifact.

const THEME_KEY = "j4n-theme";

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  const btn = document.getElementById("theme-toggle");
  if (btn) btn.textContent = theme === "light" ? "🌙 Dark" : "☀ Light";
}

function initTheme() {
  const saved = localStorage.getItem(THEME_KEY);
  applyTheme(saved === "light" ? "light" : "dark");
}

document.getElementById("theme-toggle").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "light" ? "dark" : "light";
  localStorage.setItem(THEME_KEY, next);
  applyTheme(next);
});

initTheme();

// ----------------------------- Helpers --------------------------------------

function showError(el, message) {
  el.textContent = message;
  el.hidden = false;
}
function hideError(el) {
  el.hidden = true;
  el.textContent = "";
}

function downloadBlob(filename, content, mime) {
  const blob = new Blob([content], { type: mime || "text/plain" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function renamedFilename(rawName, fallback) {
  const trimmed = (rawName || "").trim();
  if (!trimmed) return fallback;
  const ext = fallback.slice(fallback.lastIndexOf("."));
  const base = trimmed
    .replace(/^.*[\\/]/, "")
    .replace(/\.[^.]*$/, "")
    .replace(/[^A-Za-z0-9 _.-]/g, "_")
    .trim()
    .slice(0, 80);
  return base ? base + ext : fallback;
}

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,62}$/;
const PROTOCOLS = ["tcp", "udp", "icmp", "icmp6", "sctp", "esp", "ah", "gre", "ospf"];

// ----------------------------- Step 1: import inventory ----------------------

let inventory = null; // parsed inventory JSON, kept in memory only

const inventoryFile = document.getElementById("inventory-file");
const importError = document.getElementById("import-error");
const importSummary = document.getElementById("import-summary");
const stepBuild = document.getElementById("step-build");

inventoryFile.addEventListener("change", () => {
  hideError(importError);
  importSummary.hidden = true;
  stepBuild.hidden = true;

  const file = inventoryFile.files[0];
  if (!file) return;

  const reader = new FileReader();
  reader.onerror = () => showError(importError, "Could not read the file.");
  reader.onload = () => {
    let data;
    try {
      data = JSON.parse(String(reader.result));
    } catch (e) {
      showError(importError, "Not a valid JSON file.");
      return;
    }
    if (!data || typeof data.zones !== "object") {
      showError(importError, "This doesn't look like an srxtool-go inventory export " +
        "(expected a top-level \"zones\" object). Use the report.json downloaded from " +
        "the Analyze page, or produced by \"srxtool inventory ... --json\".");
      return;
    }
    inventory = data;
    const zoneCount = Object.keys(data.zones).length;
    const addrCount = (data.address_objects || []).length;
    const appCount = (data.application_objects || []).length;
    importSummary.textContent =
      "Loaded: " + zoneCount + " zone(s), " + addrCount + " address object(s), " +
      appCount + " application(s).";
    importSummary.hidden = false;
    initBuilder(data);
    stepBuild.hidden = false;
  };
  reader.readAsText(file);
});

// ----------------------------- Step 2: build the rule -------------------------

const state = {
  source: [], // [{kind:"existing"|"new", name, prefix?}]
  destination: [],
  sourceAny: false,
  destAny: false,
  applications: [], // [{kind:"existing"|"new", name, terms?}] — one or several, mirrors source/destination
  appAny: false,
};

function initBuilder(inv) {
  state.source = [];
  state.destination = [];
  state.sourceAny = false;
  state.destAny = false;
  state.applications = [];
  state.appAny = false;
  document.getElementById("source-any").checked = false;
  document.getElementById("dest-any").checked = false;
  document.getElementById("app-any").checked = false;

  const zones = Object.keys(inv.zones || {}).sort();
  fillSelect(document.getElementById("from-zone"), zones, zones[0] || "");
  fillSelect(document.getElementById("to-zone"), zones, zones.find((z) => z !== zones[0]) || zones[0] || "");

  fillNamedOptionSelect("app-existing", applicationNames(inv).map((name) => ({ name })),
    "— add an existing application —");

  refreshZoneObjectOptions(inv);
  renderChips();
  document.getElementById("step-result").hidden = true;
}

function applicationNames(inv) {
  const names = (inv.application_objects || []).map((a) => a.name)
    .concat((inv.application_sets || []).map((s) => s.name));
  return names.sort();
}

function fillSelect(sel, values, selected) {
  sel.replaceChildren();
  for (const v of values) {
    const opt = document.createElement("option");
    opt.value = v;
    opt.textContent = v;
    if (v === selected) opt.selected = true;
    sel.appendChild(opt);
  }
}

// objectsForZone: an address object belongs to a zone either because it
// lives in that zone's own book, or in a global book attached to that zone
// — srxtool-go's inventory export already folds both cases into each
// object's "zones" list, so a simple membership test is enough here.
function objectsForZone(inv, zone) {
  return (inv.address_objects || []).filter((o) => (o.zones || []).includes(zone));
}

function refreshZoneObjectOptions(inv) {
  const fromZone = document.getElementById("from-zone").value;
  const toZone = document.getElementById("to-zone").value;
  fillObjectSelect("source-existing", objectsForZone(inv, fromZone));
  fillObjectSelect("dest-existing", objectsForZone(inv, toZone));
}

function fillObjectSelect(id, objects) {
  fillNamedOptionSelect(id, objects, "— add an existing object —");
}

// fillNamedOptionSelect fills a <select> with a leading placeholder
// (unselectable, empty value) followed by one <option> per item — shared
// by the address-object picker (with its "(prefix)" hint) and the
// application picker.
function fillNamedOptionSelect(id, items, placeholderText) {
  const sel = document.getElementById(id);
  sel.replaceChildren();
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = placeholderText;
  sel.appendChild(placeholder);
  for (const o of items) {
    const opt = document.createElement("option");
    opt.value = o.name;
    opt.textContent = o.name + (o.prefix ? " (" + o.prefix + ")" : "");
    sel.appendChild(opt);
  }
}

document.getElementById("from-zone").addEventListener("change", () => {
  state.source = [];
  state.sourceAny = false;
  document.getElementById("source-any").checked = false;
  refreshZoneObjectOptions(inventory);
  renderChips();
});
document.getElementById("to-zone").addEventListener("change", () => {
  state.destination = [];
  state.destAny = false;
  document.getElementById("dest-any").checked = false;
  refreshZoneObjectOptions(inventory);
  renderChips();
});

document.getElementById("source-add-existing").addEventListener("click", () => {
  addExistingObject("source-existing", state.source);
});
document.getElementById("dest-add-existing").addEventListener("click", () => {
  addExistingObject("dest-existing", state.destination);
});
function addExistingObject(selectId, list) {
  const sel = document.getElementById(selectId);
  const name = sel.value;
  if (!name) return;
  if (!list.some((o) => o.kind === "existing" && o.name === name)) {
    list.push({ kind: "existing", name });
  }
  sel.value = "";
  renderChips();
}

document.getElementById("source-any").addEventListener("change", (e) => {
  state.sourceAny = e.target.checked;
  renderChips();
});
document.getElementById("dest-any").addEventListener("change", (e) => {
  state.destAny = e.target.checked;
  renderChips();
});
document.getElementById("app-any").addEventListener("change", (e) => {
  state.appAny = e.target.checked;
  renderChips();
});

function renderChips() {
  renderChipGroup("source-list", state.source, (i) => {
    state.source.splice(i, 1);
    renderChips();
  });
  renderChipGroup("dest-list", state.destination, (i) => {
    state.destination.splice(i, 1);
    renderChips();
  });
  renderChipGroup("app-list", state.applications, (i) => {
    state.applications.splice(i, 1);
    renderChips();
  });
  const srcDisabled = state.sourceAny;
  const dstDisabled = state.destAny;
  const appDisabled = state.appAny;
  document.getElementById("source-existing").disabled = srcDisabled;
  document.getElementById("source-add-existing").disabled = srcDisabled;
  document.getElementById("source-new-btn").disabled = srcDisabled;
  document.getElementById("dest-existing").disabled = dstDisabled;
  document.getElementById("dest-add-existing").disabled = dstDisabled;
  document.getElementById("dest-new-btn").disabled = dstDisabled;
  document.getElementById("app-existing").disabled = appDisabled;
  document.getElementById("app-add-existing").disabled = appDisabled;
  document.getElementById("app-new-btn").disabled = appDisabled;
}

// renderChipGroup renders one list (source, destination, or applications)
// as removable chips. An application chip additionally shows its
// protocol/port summary for "new" entries, same idea as an address chip
// showing its prefix.
function renderChipGroup(containerId, list, onRemove) {
  const container = document.getElementById(containerId);
  container.replaceChildren();
  list.forEach((o, i) => {
    const chip = document.createElement("span");
    chip.className = "chip";
    const label = document.createElement("span");
    if (o.kind === "new" && o.prefix !== undefined) {
      label.textContent = "NEW: " + o.name + " (" + o.prefix + ")";
    } else if (o.kind === "new" && o.terms) {
      label.textContent = "NEW: " + o.name + ": " +
        o.terms.map((t) => t.protocol + (t.port ? "/" + t.port : "")).join(", ");
    } else {
      label.textContent = o.name;
    }
    chip.appendChild(label);
    const rm = document.createElement("button");
    rm.type = "button";
    rm.textContent = "×";
    rm.setAttribute("aria-label", "Remove");
    rm.addEventListener("click", () => onRemove(i));
    chip.appendChild(rm);
    container.appendChild(chip);
  });
}

// --- "New IP object" dialog, shared by source and destination -----------

const addrDialog = document.getElementById("addr-dialog");
let addrDialogTarget = null;

document.getElementById("source-new-btn").addEventListener("click", () => openAddrDialog("source"));
document.getElementById("dest-new-btn").addEventListener("click", () => openAddrDialog("destination"));

function openAddrDialog(target) {
  addrDialogTarget = target;
  document.getElementById("addr-name").value = "";
  document.getElementById("addr-prefix").value = "";
  hideError(document.getElementById("addr-error"));
  const zone = target === "source"
    ? document.getElementById("from-zone").value
    : document.getElementById("to-zone").value;
  document.getElementById("addr-zone-hint").textContent =
    "Will be created in the local address book of zone “" + zone + "”.";
  addrDialog.showModal();
}
document.getElementById("addr-cancel").addEventListener("click", () => addrDialog.close());
document.getElementById("addr-confirm").addEventListener("click", () => {
  const errEl = document.getElementById("addr-error");
  const name = document.getElementById("addr-name").value.trim();
  const prefix = document.getElementById("addr-prefix").value.trim();
  if (!NAME_RE.test(name)) {
    showError(errEl, "Invalid name: letters, digits, and _ . : / @ + - only (1-63 characters).");
    return;
  }
  if (!prefix) {
    showError(errEl, "Enter an IP address or a network (e.g. 10.20.30.5 or 10.20.30.0/24).");
    return;
  }
  const list = addrDialogTarget === "source" ? state.source : state.destination;
  list.push({ kind: "new", name, prefix });
  addrDialog.close();
  renderChips();
});

// --- applications: add an existing one, or open the dialog for a new one -

document.getElementById("app-add-existing").addEventListener("click", () => {
  addExistingObject("app-existing", state.applications);
});

// --- "New application" dialog --------------------------------------------
// Adding a new application here appends it to state.applications — a rule
// can combine any number of existing applications and freshly-defined
// ones (e.g. "junos-http" + "junos-https" + a custom "APP-9000"), all
// matched together by the generated policy.

const appDialog = document.getElementById("app-dialog");
let appDialogTerms = [];

document.getElementById("app-new-btn").addEventListener("click", () => {
  appDialogTerms = [{ protocol: "tcp", port: "" }];
  document.getElementById("newapp-name").value = "";
  hideError(document.getElementById("app-dialog-error"));
  renderTermRows();
  appDialog.showModal();
});
document.getElementById("app-cancel").addEventListener("click", () => appDialog.close());
document.getElementById("newapp-add-term").addEventListener("click", () => {
  appDialogTerms.push({ protocol: "tcp", port: "" });
  renderTermRows();
});

function renderTermRows() {
  const container = document.getElementById("newapp-terms");
  container.replaceChildren();
  appDialogTerms.forEach((t, i) => {
    const row = document.createElement("div");
    row.className = "term-row";

    const protoSel = document.createElement("select");
    for (const p of PROTOCOLS) {
      const opt = document.createElement("option");
      opt.value = p;
      opt.textContent = p;
      if (p === t.protocol) opt.selected = true;
      protoSel.appendChild(opt);
    }
    protoSel.addEventListener("change", (e) => { t.protocol = e.target.value; });

    const portInput = document.createElement("input");
    portInput.type = "text";
    portInput.placeholder = "port, e.g. 8443 or 8000-8010";
    portInput.value = t.port;
    portInput.addEventListener("input", (e) => { t.port = e.target.value; });

    const rm = document.createElement("button");
    rm.type = "button";
    rm.textContent = "×";
    rm.addEventListener("click", () => {
      appDialogTerms.splice(i, 1);
      renderTermRows();
    });

    row.appendChild(protoSel);
    row.appendChild(portInput);
    row.appendChild(rm);
    container.appendChild(row);
  });
}

document.getElementById("app-confirm").addEventListener("click", () => {
  const errEl = document.getElementById("app-dialog-error");
  const name = document.getElementById("newapp-name").value.trim();
  if (!NAME_RE.test(name)) {
    showError(errEl, "Invalid name: letters, digits, and _ . : / @ + - only (1-63 characters).");
    return;
  }
  if (appDialogTerms.length === 0) {
    showError(errEl, "Add at least one protocol/port.");
    return;
  }
  state.applications.push({
    kind: "new",
    name,
    terms: appDialogTerms.map((t) => ({ protocol: t.protocol, port: t.port.trim() })),
  });
  appDialog.close();
  renderChips();
});

// --- Generate ---------------------------------------------------------

const builderForm = document.getElementById("builder-form");
const builderError = document.getElementById("builder-error");
const stepResult = document.getElementById("step-result");

builderForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  hideError(builderError);
  stepResult.hidden = true;

  const payload = {
    rule_name: document.getElementById("rule-name").value.trim(),
    from_zone: document.getElementById("from-zone").value,
    to_zone: document.getElementById("to-zone").value,
    action: document.querySelector('input[name="action"]:checked').value,
    log_session_close: document.getElementById("log-close").checked,
    source: state.sourceAny ? [{ kind: "any" }] : state.source,
    destination: state.destAny ? [{ kind: "any" }] : state.destination,
    applications: state.appAny ? [{ kind: "any" }] : state.applications,
  };

  try {
    const resp = await fetch("/api/generate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    let data;
    try { data = await resp.json(); } catch (_) { data = null; }
    if (!resp.ok) {
      showError(builderError, (data && data.error) || ("An error occurred (code " + resp.status + ")."));
      return;
    }
    renderResults(data);
  } catch (err) {
    showError(builderError, "Could not reach the server.");
  }
});

function renderResults(data) {
  const setText = (data.all_commands || []).join("\n");
  const rbText = (data.rollback || []).join("\n");
  document.getElementById("set-output").textContent = setText;
  document.getElementById("rollback-output").textContent = rbText;
  document.getElementById("download-set").onclick = () =>
    downloadBlob(renamedFilename(document.getElementById("set-name").value, "rule.set"), setText, "text/plain");
  document.getElementById("download-rollback").onclick = () =>
    downloadBlob(renamedFilename(document.getElementById("rollback-name").value, "rule-rollback.set"), rbText, "text/plain");
  stepResult.hidden = false;
  stepResult.scrollIntoView({ behavior: "smooth", block: "start" });
}
