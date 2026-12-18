// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Chat: the main screen. A conversation list, the thread, the composer with a live view of what
   will leave, and the Codebook drawer (placeholder <-> real value, which never leaves this device). */
import { get, post, patch, del, uploadFile, streamMessage } from "../api.js";
import { h, clear, icon, banner, loading, openDialog, confirmDialog, toast, busy, field, debounce, remember, recall,
  plural, typeTitle, formMessage } from "../ui.js";
import { sealedNodes, rawNodes, markRestored, handleMark, rawMark, OPEN, CLOSE } from "../text.js";
import { renderMarkdown } from "../md.js";
import { plainText } from "../wording.js";
import { openReceipt } from "./receipts.js";

const STARTERS = [
  "Write a polite reminder to Rajesh Kumar that his payment of $1,245 was due on 5 November 2026. Work out the 2% late fee.",
  "Meridian Finance quoted $48,750 and Corvus Labs quoted $46,900 for the same work. Which is cheaper, and by how much?"
];
const ACCEPT = ".csv,.tsv,.xlsx,.xlsm,.sqlite,.sqlite3,.db,.txt,.md,.markdown,.json,.log,.xml,.html,.htm,.yaml,.yml,.pdf,.docx";

function segmented(options, current, onPick, label, extra) {
  const el = h("div.seg" + (extra || ""), { role: "group", "aria-label": label });
  options.forEach(([value, text]) => {
    el.append(h("button", { type: "button", "aria-pressed": String(value === current), onclick: () => onPick(value) }, text));
  });
  return el;
}

export async function mount(root, ctx) {
  const coarse = window.matchMedia("(pointer: coarse)").matches;
  const st = {
    convs: [], conv: null, msgs: [], files: [], allFiles: null, book: [], bookMap: new Map(), receipts: new Map(),
    models: [], attach: [], uploading: 0, sending: false, abort: null, previewSeq: 0, lastPreview: null,
    previewOpen: recall("et-preview", "1") !== "0"
  };

  /* ---------- Skeleton ---------- */
  const convList = h("div.conv-list");
  const convSearch = h("input", { type: "search", placeholder: "Find a conversation", "aria-label": "Find a conversation" });
  const newChat = h("a.btn.sm", { href: "/chat" }, icon("plus"), "New chat");
  const side = h("aside.convs", { "aria-label": "Conversations" },
    h("div.side-head", h("h2", "Conversations"), newChat),
    h("label.pb-conv-search", icon("search"), convSearch),
    convList,
    h("div.side-foot", icon("lock"), h("span", "Stored encrypted on this device.")));

  const title = h("h1", "New chat");
  const bookCount = h("span.num", "0");
  const bookBtn = h("button.btn.quiet.xs", { type: "button", "aria-expanded": "false", title: "Placeholders and the real values behind them" }, icon("book"), "Codebook", bookCount);
  const sideBtn = h("button.icon-btn.line.only-narrow", { type: "button", "aria-label": "Show conversations" }, icon("menu"));
  const thread = h("div.thread", { role: "log", "aria-label": "Messages", tabindex: "0" });

  const ta = h("textarea", { rows: 1, placeholder: window.innerWidth < 520 ? "Ask anything. Details stay here." : "Ask anything. Private details stay on this device.", "aria-label": "Your message", enterKeyHint: coarse ? "enter" : "send" });
  const sendBtn = h("button.send", { type: "button", "aria-label": "Send", disabled: true }, icon("send"));
  const model = h("select", { "aria-label": "AI model", title: "Which AI answers" });
  const attachBtn = h("button.icon-btn.line", { type: "button", "aria-label": "Attach a file", "aria-haspopup": "true", title: "Attach a file" }, icon("clip"));
  const fileInput = h("input", { type: "file", multiple: true, accept: ACCEPT, hidden: true, "aria-hidden": "true", tabIndex: -1 });
  const attachHolder = h("div.attach-holder", attachBtn, fileInput);
  const attachRow = h("div.attach-row", { hidden: true });
  const preview = h("div.leaves", { hidden: true, "aria-live": "polite" });
  const composer = h("div.composer", attachRow, ta, h("div.composer-foot", attachHolder, model, h("span.grow"), sendBtn));
  const aiNote = h("p.pb-ai-note");
  const composerWrap = h("div.composer-wrap", preview, composer, aiNote);

  const bookSearch = h("input", { type: "search", placeholder: "Find a name, amount or placeholder", "aria-label": "Search the Codebook" });
  const bookList = h("div.cb-list");
  const book = h("aside.codebook", { "aria-label": "Codebook" },
    h("div.side-head", h("h2", "Codebook"), h("button.icon-btn", { type: "button", "aria-label": "Close the Codebook", onclick: () => setBook(false) }, icon("x"))),
    h("div.banner.stay.cb-note", icon("lock"), h("div", h("b", "Never leaves this device"),
      h("p", "The AI only ever sees the blue placeholders. This list of what each one stands for stays here, encrypted."))),
    h("div.cb-search", bookSearch),
    bookList);

  const scrim = h("button.scrim", { type: "button", "aria-label": "Close panel", tabIndex: -1 });
  const wrap = h("div.chat",
    side,
    h("section.thread-wrap", { "aria-label": "Conversation" },
      h("div.thread-head", sideBtn, title, bookBtn),
      thread, composerWrap),
    book, scrim);
  root.append(wrap);

  const setSide = (open) => { wrap.classList.toggle("side-open", open); if (open) { wrap.classList.remove("cb-open"); bookBtn.setAttribute("aria-expanded", "false"); } };
  function setBook(open) {
    wrap.classList.toggle("cb-open", open);
    bookBtn.setAttribute("aria-expanded", String(open));
    if (open) { wrap.classList.remove("side-open"); }
    if (window.innerWidth > 980) { remember("et-codebook", open ? "1" : "0"); }
  }
  sideBtn.addEventListener("click", () => setSide(true));
  bookBtn.addEventListener("click", () => setBook(!wrap.classList.contains("cb-open")));
  scrim.addEventListener("click", () => { setSide(false); setBook(false); });
  newChat.addEventListener("click", (e) => { if (!st.conv) { e.preventDefault(); setSide(false); ta.focus(); } });
  const onKey = (e) => { if (e.key === "Escape" && !document.querySelector("dialog[open]")) { setSide(false); if (window.innerWidth <= 980) { setBook(false); } closePop(); } };
  document.addEventListener("keydown", onKey);

  /* ---------- Conversations ---------- */
  function drawConvs() {
    if (!st.convs.length) {
      clear(convList, h("p.conv-empty", "No conversations yet. Your first message starts one."));
      return;
    }
    const q = convSearch.value.trim().toLowerCase();
    const shown = st.convs.filter((c) => !q || String(c.title).toLowerCase().includes(q));
    if (!shown.length) { clear(convList, h("p.conv-empty", "No conversation is called that.")); return; }
    clear(convList, shown.map((c) => h("div.conv" + (st.conv && st.conv.id === c.id ? ".on" : ""),
      h("a", { href: "/chat/" + c.id, title: c.title, "aria-current": st.conv && st.conv.id === c.id ? "true" : null }, c.title),
      h("button.icon-btn", { type: "button", "aria-label": "Rename or delete: " + c.title, onclick: () => convDialog(c) }, icon("more")))));
  }

  convSearch.addEventListener("input", () => drawConvs());
  /* Say plainly which AI answers: the service set in Settings, and that it only ever sees placeholders. */
  function drawAiNote() {
    const m = st.models.find((x) => x.id === model.value);
    const admin = ctx.state.user.role === "admin";
    clear(aiNote, icon("info"), m
      ? h("span", "Answers come from ", h("b", m.label), ", the AI service set in ", admin ? h("a", { href: "/settings/providers" }, "Settings") : "Settings", ". It only sees the blue placeholders.")
      : h("span", "No AI service is set up yet. ", admin ? h("a", { href: "/settings/providers" }, "Add one in Settings") : "Ask your admin to add one in Settings", "."));
  }

  async function loadConvs() {
    st.convs = (await get("/api/conversations")).conversations;
    drawConvs();
  }

  function convDialog(c) {
    const name = h("input", { type: "text", value: c.title, maxLength: 120 });
    const msg = h("p.form-msg", { hidden: true });
    const save = h("button.btn.sm", { type: "submit" }, "Save name");
    const remove = h("button.btn.sm.danger", { type: "button" }, icon("trash"), "Delete");
    const form = h("form.form", field("Name of this conversation", name), msg);
    const dlg = openDialog({ title: "Conversation", small: true, body: form, foot: [remove, save] });
    save.addEventListener("click", () => form.requestSubmit());
    form.addEventListener("submit", (e) => {
      e.preventDefault();
      busy(save, async () => {
        const res = await patch("/api/conversations/" + c.id, { title: name.value.trim() || "New chat" });
        Object.assign(c, res.conversation);
        if (st.conv && st.conv.id === c.id) { st.conv.title = c.title; title.textContent = c.title; }
        drawConvs();
        dlg.close();
      }, msg);
    });
    remove.addEventListener("click", async () => {
      const yes = await confirmDialog({ title: "Delete this conversation?", danger: true, yes: "Delete",
        text: "The messages and the Codebook for this conversation are deleted from this device. This cannot be undone. Receipts are kept." });
      if (!yes) { return; }
      busy(remove, async () => {
        await del("/api/conversations/" + c.id);
        dlg.close();
        toast("Conversation deleted");
        if (st.conv && st.conv.id === c.id) { ctx.navigate("/chat", { replace: true }); } else { await loadConvs(); }
      }, msg);
    });
  }

  /* ---------- Codebook ---------- */
  function setBookEntries(entries) {
    st.book = entries;
    st.bookMap = new Map(entries.map((e) => [e.handle, e.text]));
    bookCount.textContent = String(entries.length);
    drawBook();
  }

  function drawBook() {
    const q = bookSearch.value.trim().toLowerCase();
    const rows = st.book.filter((e) => !q || e.handle.toLowerCase().includes(q) || String(e.text).toLowerCase().includes(q));
    if (!st.book.length) {
      clear(bookList, h("p.muted.small", "Nothing here yet. When you send a message, every private detail and the placeholder that replaced it is listed here."));
      return;
    }
    if (!rows.length) { clear(bookList, h("p.muted.small", "Nothing matches that search.")); return; }
    const groups = new Map();
    rows.forEach((e) => { if (!groups.has(e.type)) { groups.set(e.type, []); } groups.get(e.type).push(e); });
    clear(bookList, Array.from(groups.entries()).map(([type, list]) => h("div.cb-group",
      h("h3", typeTitle(type) + " · " + list.length),
      list.map((e) => h("div.cb-row", handleMark(OPEN + e.handle + CLOSE), h("span.arrow", { "aria-hidden": "true" }, "↔"), rawMark(e.text))))));
  }
  bookSearch.addEventListener("input", drawBook);

  async function loadBook() {
    if (!st.conv) { setBookEntries([]); return; }
    try { setBookEntries((await get("/api/conversations/" + st.conv.id + "/codebook")).entries); } catch (e) { /* keep what is shown */ }
  }

  /* ---------- Messages ---------- */
  const nearBottom = () => thread.scrollHeight - thread.scrollTop - thread.clientHeight < 90;
  const toBottom = () => { thread.scrollTop = thread.scrollHeight; };

  function originalsOf(m) {
    if (m.items) { return m.items.map((i) => i.original); }
    return (m.handles || []).map((name) => st.bookMap.get(name)).filter(Boolean);
  }

  function fileChips(ids) {
    return (ids || []).map((id) => {
      const f = st.files.find((x) => x.id === id) || (st.allFiles || []).find((x) => x.id === id);
      return f ? h("span.chip.is-raw", { title: fileNote(f) }, icon(f.kind === "table" ? "table" : "file"), h("span", f.name)) : null;
    });
  }

  function receiptChip(r) {
    if (!r || !r.id) { return null; }
    const known = st.receipts.get(r.id) || {};
    const n = r.n || known.n, verdict = r.verdict || known.verdict || "pass";
    const pass = verdict === "pass";
    return h("button.chip." + (pass ? "is-ok" : "is-raw"), { type: "button", onclick: () => openReceipt(r.id),
      title: pass ? "Signed proof of what left the device for this message" : "Signed proof that this message was stopped" },
    icon(pass ? "shield" : "block"), "Receipt" + (n ? " #" + n : "") + (pass ? "" : " · stopped"));
  }

  function userMsg(m) {
    const left = m.view === "left" && !!m.outbound;
    const bubble = h("div.bubble" + (left ? ".left" : "") + (m.state === "pending" ? ".pending" : ""));
    if (left) { bubble.append(sealedNodes(m.outbound)); }
    else { bubble.append(rawNodes(m.content || "(no message, only the attached file)", originalsOf(m))); }
    const kept = m.items ? m.items.length : (m.handles || []).length;
    const foot = h("div.msg-foot");
    foot.append(...fileChips(m.fileIds).filter(Boolean));
    if (m.state === "pending") {
      foot.append(h("span.status", h("span.spin"), "Swapping private details for placeholders"));
    } else if (m.state === "ok") {
      foot.append(kept
        ? h("button.chip.is-raw", { type: "button", onclick: () => setBook(true), title: "Open the Codebook" }, icon("lock"), plural(kept, "detail") + " stayed here")
        : h("span.chip", "No private details in this message"));
    }
    const chip = receiptChip(m.receipt);
    if (chip) { foot.append(chip); }
    return h("article.msg.me", { "aria-label": "You" },
      h("div.msg-top", h("span", "You"),
        m.outbound ? segmented([["wrote", "What you wrote"], ["left", "What left the device"]], m.view, (v) => { m.view = v; draw(m); }, "Show", left ? ".leave" : "") : null),
      bubble,
      left ? h("p.note-line", icon("info"), h("span", "This is the whole of this message as it left. The placeholder guide and the earlier messages of this chat went with it, sealed the same way.")) : null,
      m.state === "blocked" ? banner("warn", "block", "Nothing was sent",
        plural(m.blocked || 1, "detail") + " could not be confirmed as safe to leave, so this device stopped the message. Your text is back in the box below. Try rewording it.") : null,
      foot);
  }

  function steps(m) {
    return h("ul.steps", m.statuses.map((text, i) => {
      const now = i === m.statuses.length - 1 && m.streaming;
      const local = /your side|on this device/i.test(text);
      return h("li" + (now ? ".now" : "") + (local ? ".local" : ""), now ? h("span.spin") : icon("check"), text + (local && now ? ". The rows never leave." : ""));
    }));
  }

  function replyBody(m) {
    return renderMarkdown(markRestored(m.content, m.outbound, st.bookMap), { breaks: true });
  }

  function aiMsg(m) {
    const wrote = m.view === "wrote" && !!m.outbound;
    const report = (m.meta && m.meta.report) || {};
    const parts = [];
    let bubble = null;
    if (m.content || wrote) {
      bubble = h("div.bubble" + (wrote ? ".left" : ""));
      if (wrote) { bubble.append(sealedNodes(m.outbound)); } else { bubble.append(replyBody(m)); }
      m.bodyEl = wrote ? null : bubble;
    } else if (m.streaming) {
      bubble = h("div.bubble", m.statuses.length ? steps(m) : h("div.status", h("span.dots", h("i"), h("i"), h("i")), "Waiting for the AI. It is reading placeholders, not your details."));
      m.bodyEl = null;
    }
    if (bubble) { parts.push(bubble); }
    if (m.content && m.statuses.length && !m.streaming) { /* steps are summarised in the footer once finished */ }
    if (m.error) { parts.push(banner("warn", "alert", m.stopped ? "Stopped" : "The reply did not arrive", m.error)); }
    const foot = h("div.msg-foot");
    if (!m.streaming && m.meta) {
      if (report.ran_locally) {
        foot.append(h("span.chip.is-raw", { title: "The AI saw the column names and types, not the rows. Its analysis ran here, on the real rows." }, icon("device"), "Worked out on your side"));
        if (report.sandboxed === false) { foot.append(h("span.chip", "Ran without the extra safety box")); }
      }
      if (report.ran_locally === false && report.error) { foot.append(h("span.chip.is-raw", icon("alert"), "The analysis could not be run here")); }
      if (report.restored) { foot.append(h("span.chip", plural(report.restored, "real value") + " put back")); }
      if (report.computed) { foot.append(h("span.chip", plural(report.computed, "sum") + " worked out here")); }
      const unknown = (report.unknown_handles || []).length, failed = (report.compute_errors || []).length;
      if (unknown) { foot.append(h("span.chip.is-raw", icon("alert"), plural(unknown, "placeholder") + " this device does not know")); }
      if (failed) { foot.append(h("span.chip.is-raw", icon("alert"), plural(failed, "sum") + " could not be worked out")); }
      if (m.meta.model) { foot.append(h("span.dim", m.meta.model)); }
    }
    if (m.meta && m.meta.code && !m.streaming) {
      parts.push(h("details.more", h("summary", "See the analysis the AI wrote. It ran here, on your rows."),
        h("pre.code", { tabindex: "0" }, m.meta.code)));
    }
    return h("article.msg.ai", { "aria-label": "AI reply", "aria-busy": m.streaming ? "true" : null },
      h("div.msg-top", h("span", "AI"),
        m.outbound && !m.streaming ? segmented([["read", "What you read"], ["wrote", "What the AI wrote"]], m.view, (v) => { m.view = v; draw(m); }, "Show", wrote ? ".leave" : "") : null),
      parts, foot.childNodes.length ? foot : null);
  }

  function draw(m) {
    const fresh = m.role === "user" ? userMsg(m) : aiMsg(m);
    if (m.el && m.el.parentNode) { m.el.replaceWith(fresh); }
    m.el = fresh;
    return fresh;
  }

  function hello() {
    const noModel = !st.models.length;
    const upload = h("button", { type: "button", onclick: () => fileInput.click() }, "Attach a spreadsheet and ask a question about it. The AI sees the column names, never the rows.");
    return h("div.hello", h("div.hello-in",
      h("h2", "Ask anything. Private details stay here."),
      h("p", "Names, amounts, account numbers and dates are swapped for placeholders before your message leaves. The AI works on the placeholders, and this device puts the real values back into the answer."),
      h("p.demo-line", { "aria-hidden": "true" }, rawMark("Rajesh Kumar"), " ", rawMark("$1,245"), h("span.dim", "  →  "), handleMark(OPEN + "NAME_1" + CLOSE), " ", handleMark(OPEN + "NAME_2" + CLOSE), " ", handleMark(OPEN + "AMT_1" + CLOSE)),
      noModel ? h("div.banner.warn", { role: "alert" }, icon("alert"), h("div", h("b", "No AI is connected yet"),
        h("p", ctx.state.user.role === "admin" ? "Add an AI service in Settings, then come back." : "Ask your admin to add an AI service in Settings."),
        ctx.state.user.role === "admin" ? h("a.btn.xs", { href: "/settings/providers", style: "margin-top:8px" }, icon("plus"), "Add an AI service") : null)) : null,
      h("div.starts", STARTERS.map((s) => h("button", { type: "button", onclick: () => { ta.value = s; grow(); onInput(); ta.focus(); } }, s)), upload)));
  }

  function drawThread() {
    if (!st.msgs.length) { clear(thread, hello()); return; }
    clear(thread, h("div.thread-in", st.msgs.map(draw)));
    toBottom();
  }

  /* ---------- Composer ---------- */
  function fileNote(f) {
    return f.kind === "table" ? "The rows stay on this device. The AI sees only the column names and types."
      : "The text of this document is sealed like a message before it leaves.";
  }

  function drawAttach() {
    const chips = [];
    st.files.forEach((f) => chips.push(h("span.chip.is-raw", { title: fileNote(f) }, icon(f.kind === "table" ? "table" : "file"), h("span", f.name), h("span.dim", "in this chat"))));
    st.attach.forEach((f) => chips.push(h("span.chip.is-raw", { title: fileNote(f) }, icon(f.kind === "table" ? "table" : "file"), h("span", f.name),
      h("button", { type: "button", "aria-label": "Remove " + f.name, onclick: () => { st.attach = st.attach.filter((x) => x.id !== f.id); drawAttach(); syncSend(); } }, icon("x")))));
    if (st.uploading) { chips.push(h("span.chip", h("span.spin"), "Reading " + plural(st.uploading, "file"))); }
    attachRow.hidden = !chips.length;
    clear(attachRow, chips);
  }

  async function addFiles(list) {
    for (const file of Array.from(list)) {
      st.uploading++;
      drawAttach();
      try {
        const res = await uploadFile(file);
        st.attach.push(res.file);
        if (st.allFiles) { st.allFiles.unshift(res.file); }
      } catch (e) {
        toast(file.name + ": " + e.message, true);
      }
      st.uploading--;
      drawAttach();
      syncSend();
    }
  }
  fileInput.addEventListener("change", () => { addFiles(fileInput.files); fileInput.value = ""; });

  let pop = null;
  function closePop() { if (pop) { pop.remove(); pop = null; attachBtn.setAttribute("aria-expanded", "false"); } }
  attachBtn.addEventListener("click", async () => {
    if (pop) { closePop(); return; }
    pop = h("div.pop", { role: "menu" }, h("button", { type: "button", role: "menuitem", onclick: () => { closePop(); fileInput.click(); } }, icon("plus"), h("span", "Upload from this computer or phone")));
    attachHolder.append(pop);
    attachBtn.setAttribute("aria-expanded", "true");
    const mine = pop;
    try {
      if (!st.allFiles) { st.allFiles = (await get("/api/files")).files; }
    } catch (e) { st.allFiles = []; }
    if (pop !== mine) { return; }
    const taken = new Set(st.attach.concat(st.files).map((f) => f.id));
    const rest = st.allFiles.filter((f) => !taken.has(f.id)).slice(0, 30);
    if (rest.length) {
      pop.append(h("div.pop-label", "Files already on this device"));
      rest.forEach((f) => pop.append(h("button", { type: "button", role: "menuitem", title: f.name, onclick: () => { st.attach.push(f); closePop(); drawAttach(); syncSend(); } },
        icon(f.kind === "table" ? "table" : "file"), h("span", f.name))));
    }
  });
  const onDocClick = (e) => { if (pop && !attachHolder.contains(e.target)) { closePop(); } };
  document.addEventListener("click", onDocClick);

  function grow() {
    ta.style.height = "auto";
    ta.style.height = Math.min(ta.scrollHeight, Math.round(window.innerHeight * 0.38)) + "px";
  }
  function syncSend() {
    if (st.sending) { return; }
    sendBtn.disabled = st.uploading > 0 || !st.models.length || (!ta.value.trim() && !st.attach.length);
  }

  function drawPreview() {
    const res = st.lastPreview;
    if (!res || !ta.value.trim()) { preview.hidden = true; return; }
    preview.hidden = false;
    const n = res.items.length;
    const toggle = h("button.link-btn.small", { type: "button", "aria-expanded": String(st.previewOpen),
      onclick: () => { st.previewOpen = !st.previewOpen; remember("et-preview", st.previewOpen ? "1" : "0"); drawPreview(); } }, st.previewOpen ? "Hide" : "Show");
    const head = h("div.leaves-head", h("span", "What will leave this device"),
      h("span.row", { style: "gap:10px;flex-wrap:nowrap" }, h("span.stay-count" + (n ? "" : ".quiet-line"), n ? plural(n, "detail") + " " + (n === 1 ? "stays" : "stay") + " here" : "No private details found"), toggle));
    const kids = [head];
    if (st.previewOpen) {
      kids.push(h("div.leaves-text", { tabindex: "0" }, sealedNodes(res.outbound)));
      if (n) {
        kids.push(h("div.leaves-pairs", res.items.map((it) => h("span.pair", rawMark(it.original), h("span.arrow", { "aria-hidden": "true" }, "→"), h("span.sr", "leaves as"), handleMark(OPEN + it.handle + CLOSE)))));
      }
      const tables = st.attach.concat(st.files).filter((f) => f.kind === "table");
      if (tables.length) { kids.push(h("div.quiet-line", "Also leaves: the column names and types of " + tables.map((f) => f.name).join(", ") + ". The rows stay here.")); }
      if (res.violations) { kids.push(h("div.quiet-line", plural(res.violations, "more detail") + " will also be swapped for a placeholder when you send.")); }
    }
    clear(preview, kids);
  }

  const runPreview = debounce(async () => {
    const text = ta.value;
    if (!text.trim()) { st.lastPreview = null; drawPreview(); return; }
    const seq = ++st.previewSeq;
    try {
      const res = await post("/api/preview", { text });
      if (seq !== st.previewSeq) { return; }
      st.lastPreview = res;
    } catch (e) {
      if (seq !== st.previewSeq) { return; }
      st.lastPreview = null;
    }
    drawPreview();
  }, 260);

  function onInput() {
    syncSend();
    if (!ta.value.trim()) { st.previewSeq++; st.lastPreview = null; drawPreview(); runPreview.cancel(); return; }
    runPreview();
  }
  ta.addEventListener("input", () => { grow(); onInput(); });
  ta.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey && !e.isComposing && !coarse) { e.preventDefault(); if (!sendBtn.disabled && !st.sending) { send(); } }
  });
  sendBtn.addEventListener("click", () => { if (st.sending) { if (st.abort) { st.abort.abort(); } } else { send(); } });
  model.addEventListener("change", () => { remember("et-model", model.value); drawAiNote(); });

  const section = wrap.querySelector(".thread-wrap");
  section.addEventListener("dragover", (e) => { if (e.dataTransfer && Array.from(e.dataTransfer.types || []).includes("Files")) { e.preventDefault(); } });
  section.addEventListener("drop", (e) => { if (e.dataTransfer && e.dataTransfer.files.length) { e.preventDefault(); addFiles(e.dataTransfer.files); } });

  function setSending(on) {
    st.sending = on;
    sendBtn.classList.toggle("stop", on);
    sendBtn.setAttribute("aria-label", on ? "Stop" : "Send");
    clear(sendBtn, icon(on ? "stop" : "send"));
    sendBtn.disabled = false;
    if (!on) { syncSend(); }
  }

  async function send() {
    const text = ta.value.trim();
    const files = st.attach.slice();
    if ((!text && !files.length) || st.sending) { return; }
    setSending(true);
    const um = { role: "user", content: text, outbound: "", items: null, fileIds: files.map((f) => f.id), state: "pending", view: "wrote", receipt: null };
    const am = { role: "assistant", content: "", outbound: "", meta: null, statuses: [], streaming: true, view: "read", error: null };
    let finished = false, queued = false, createdNow = false, saved = false;
    const restore = () => { if (!ta.value.trim()) { ta.value = text; grow(); onInput(); } st.attach = files.filter((f) => !st.files.some((x) => x.id === f.id)); drawAttach(); syncSend(); };
    try {
      if (!st.conv) {
        st.conv = (await post("/api/conversations", { model: model.value || null })).conversation;
        history.replaceState(null, "", "/chat/" + st.conv.id);
        createdNow = true;
        title.textContent = (text || "Attached file").slice(0, 60);
      }
      const first = !st.msgs.length;
      st.msgs.push(um, am);
      if (first) { clear(thread, h("div.thread-in")); }
      const holder = thread.querySelector(".thread-in");
      holder.append(draw(um), draw(am));
      toBottom();
      ta.value = ""; grow(); st.attach = []; st.previewSeq++; st.lastPreview = null; drawPreview(); drawAttach();
      st.abort = new AbortController();
      const paint = () => {
        queued = false;
        const stick = nearBottom();
        if (am.bodyEl && am.view === "read") { clear(am.bodyEl, replyBody(am)); } else { draw(am); }
        if (stick) { toBottom(); }
      };
      await streamMessage(st.conv.id, { text, model: model.value || undefined, file_ids: um.fileIds }, (ev) => {
        const stick = nearBottom();
        if (ev.type === "sealed") {
          um.outbound = ev.outbound; um.items = ev.items; um.state = "ok";
          const have = new Set(st.book.map((e) => e.handle));
          setBookEntries(st.book.concat(ev.items.filter((it) => !have.has(it.handle)).map((it) => ({ handle: it.handle, type: it.type, text: it.original }))));
          draw(um);
        } else if (ev.type === "receipt") {
          um.receipt = { id: ev.id, n: ev.n, verdict: ev.verdict };
          st.receipts.set(ev.id, { n: ev.n, verdict: ev.verdict });
          draw(um);
        } else if (ev.type === "status") {
          am.statuses.push(ev.text);
          draw(am);
        } else if (ev.type === "delta") {
          am.content += ev.text;
          if (!queued) { queued = true; requestAnimationFrame(paint); }
          return;
        } else if (ev.type === "done") {
          finished = true; saved = true;
          am.streaming = false; am.outbound = ev.outbound_reply || ""; am.meta = { model: ev.model, report: ev.report || {}, code: ev.code };
          files.forEach((f) => { if (!st.files.some((x) => x.id === f.id)) { st.files.push(f); } });
          draw(am); drawAttach();
        } else if (ev.type === "blocked") {
          finished = true;
          um.state = "blocked"; um.blocked = ev.count; um.receipt = { id: ev.receipt, verdict: "blocked" };
          st.msgs.splice(st.msgs.indexOf(am), 1);
          if (am.el) { am.el.remove(); }
          draw(um);
          restore();
        } else if (ev.type === "error") {
          finished = true;
          am.streaming = false; am.error = plainText(ev.message) || "Something went wrong.";
          if (um.state === "pending") { um.state = "failed"; draw(um); }
          draw(am);
          restore();
        }
        if (stick) { toBottom(); }
      }, st.abort.signal);
      if (!finished) {
        am.streaming = false;
        am.error = "The connection to this device dropped before the reply finished. Check the device and try again.";
        draw(am);
        restore();
      }
    } catch (e) {
      am.streaming = false;
      if (e && e.name === "AbortError") { am.stopped = true; am.error = "You stopped this reply. Anything already sent stays recorded in the receipt."; }
      else { am.error = e && e.message ? e.message : "Something went wrong."; }
      if (um.state === "pending") { um.state = "failed"; }
      if (st.msgs.includes(am)) { draw(um); draw(am); } else { toast(am.error, true); }
      restore();
    } finally {
      st.abort = null;
      setSending(false);
      if (createdNow && !saved && st.conv) {
        // Nothing was stored for this first message, so do not leave an empty conversation behind.
        const gone = st.conv.id;
        st.conv = null;
        title.textContent = "New chat";
        if (location.pathname === "/chat/" + gone) { history.replaceState(null, "", "/chat"); }
        del("/api/conversations/" + gone).catch(() => {}).then(() => loadConvs().catch(() => {}));
      }
      if (st.conv) {
        title.textContent = st.conv.title && st.conv.title !== "New chat" ? st.conv.title : (text || "Attached file").slice(0, 60);
        loadConvs().then(() => { const c = st.convs.find((x) => x.id === st.conv.id); if (c) { st.conv = c; title.textContent = c.title; drawConvs(); } }).catch(() => {});
        loadBook().then(() => { if (finished && am.meta && am.view === "read" && am.el && am.el.isConnected) { const stick = nearBottom(); draw(am); if (stick) { toBottom(); } } });
      }
      if (!coarse) { ta.focus(); }
    }
  }

  /* ---------- Load ---------- */
  clear(thread, loading());
  const id = ctx.params.id;
  const [convs, models, receipts, conv] = await Promise.all([
    get("/api/conversations"),
    get("/api/models").catch(() => ({ models: [] })),
    get("/api/receipts?limit=500").catch(() => ({ receipts: [] })),
    id ? get("/api/conversations/" + encodeURIComponent(id)).catch((e) => ({ error: e })) : null
  ]);
  if (conv && conv.error) {
    toast(conv.error.message, true);
    ctx.navigate("/chat", { replace: true });
    return () => {};
  }
  st.convs = convs.conversations;
  st.models = models.models || [];
  receipts.receipts.forEach((r) => st.receipts.set(r.body.id, { n: r.body.n, verdict: r.body.verdict }));
  if (!st.models.length) { model.append(h("option", { value: "" }, "No AI connected")); model.disabled = true; }
  st.models.forEach((m) => model.append(h("option", { value: m.id, title: m.label }, m.model + " · " + m.label.replace(" · " + m.model, ""))));
  const wanted = [conv && conv.conversation.model, recall("et-model", ""), models.default, st.models[0] && st.models[0].id]
    .find((v) => v && st.models.some((m) => m.id === v));
  if (wanted) { model.value = wanted; }

  if (conv) {
    st.conv = conv.conversation;
    st.files = conv.files || [];
    title.textContent = st.conv.title;
    document.title = st.conv.title + " · ExtraTunnel";
    st.msgs = conv.messages.map((m) => m.role === "user"
      ? { role: "user", content: m.content, outbound: m.outbound, handles: m.meta.handles || [], fileIds: m.meta.file_ids || [], state: "ok", view: "wrote",
        receipt: m.meta.receipt ? { id: m.meta.receipt } : null }
      : { role: "assistant", content: m.content, outbound: m.outbound, meta: m.meta || {}, statuses: [], streaming: false, view: "read", error: null });
    await loadBook();
  } else {
    setBookEntries([]);
  }
  const preAttach = ctx.query.get("file");
  if (preAttach) {
    try {
      st.allFiles = (await get("/api/files")).files;
      const f = st.allFiles.find((x) => x.id === preAttach);
      if (f && !st.files.some((x) => x.id === f.id)) { st.attach.push(f); }
    } catch (e) { /* the file can still be attached by hand */ }
    history.replaceState(null, "", location.pathname);
  }
  drawConvs();
  drawAiNote();
  drawAttach();
  drawThread();
  syncSend();
  if (window.innerWidth > 980 && recall("et-codebook", "0") === "1" && st.conv) { setBook(true); }
  if (!coarse) { setTimeout(() => ta.focus(), 0); }
  if (st.msgs.length) { setTimeout(toBottom, 0); }

  return () => {
    document.removeEventListener("keydown", onKey);
    document.removeEventListener("click", onDocClick);
    runPreview.cancel();
  };
}
