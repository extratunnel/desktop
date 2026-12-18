// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Files: upload, list and delete. For a table, show exactly what the AI is allowed to see about it. */
import { get, del, uploadFile } from "../api.js";
import { h, clear, icon, banner, empty, loading, confirmDialog, toast, fmtBytes, timeEl, plural } from "../ui.js";

const ACCEPT = ".csv,.tsv,.xlsx,.xlsm,.sqlite,.sqlite3,.db,.txt,.md,.markdown,.json,.log,.xml,.html,.htm,.yaml,.yml,.pdf,.docx";

/** Turn the shape text ("Table x:\n- column (type)") into tables and columns; null when it has another form. */
function parseShape(shape) {
  const tables = [];
  let cur = null;
  for (const line of String(shape || "").split("\n")) {
    const t = line.match(/^Table (.+?):\s*$/);
    const c = line.match(/^- (.+?) \((.+)\)\s*$/);
    if (t) { cur = { name: t[1], cols: [] }; tables.push(cur); }
    else if (c && cur) { cur.cols.push({ name: c[1], type: c[2] }); }
    else if (line.trim()) { return null; }
  }
  return tables.length ? tables : null;
}

export function shapeView(file) {
  const tables = parseShape(file.shape);
  const cols = tables ? tables.reduce((n, t) => n + t.cols.length, 0) : 0;
  return h("div.sees",
    h("b", icon("globe"), "This is all the AI can see"),
    tables
      ? tables.map((t) => [h("h4", "Table “" + t.name + "”"),
        h("ul.cols", t.cols.map((c) => h("li", h("span", c.name), h("span", c.type))))])
      : h("pre.code", file.shape || ""),
    h("p.small.muted", tables ? plural(cols, "column name") + " and the kind of value in each. Where a column holds only a few everyday choices, those choices are listed. No rows leave." : "Column names and types only."),
    tables ? h("details.more", h("summary", "The exact text that is sent"), h("pre.code", { tabindex: "0" }, file.shape)) : null);
}

export async function mount(root, ctx) {
  let files = [];
  const listEl = h("div.stack", loading());
  const input = h("input", { type: "file", multiple: true, accept: ACCEPT, hidden: true });
  const progress = h("p.small.muted", { hidden: true, role: "status" });
  const pick = h("button.btn.sm.quiet", { type: "button", onclick: () => input.click() }, icon("plus"), "Choose files");
  const headPick = h("button.btn.sm", { type: "button", onclick: () => input.click() }, icon("plus"), "Add files");
  const drop = h("div.drop.pa-drop",
    h("span.pa-drop-ico", icon("down")),
    h("div.grow", h("b", "Drop files here"), h("p", "Spreadsheets (CSV, Excel), SQLite databases, and documents (text, Markdown, PDF, Word). Up to 25 MB each."), progress),
    pick, input);
  const show = { kind: "" };
  const countEl = h("span.small.muted");
  const kindSeg = h("div.seg", { role: "group", "aria-label": "Show" }, [["", "All"], ["table", "Tables"], ["document", "Documents"]].map(([v, t]) =>
    h("button", { type: "button", "aria-pressed": String(v === show.kind), onclick: (ev) => { show.kind = v; kindSeg.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b === ev.currentTarget))); draw(); } }, t)));
  const listHead = h("div.pa-sec-head", { hidden: true }, h("div", h("h2", "Your files"), countEl), kindSeg);

  function card(f) {
    const table = f.kind === "table";
    const remove = h("button.btn.quiet.xs", { type: "button", "aria-label": "Delete " + f.name }, icon("trash"), "Delete");
    remove.addEventListener("click", async () => {
      const yes = await confirmDialog({ title: "Delete this file?", yes: "Delete", danger: true,
        text: "“" + f.name + "” is removed from this device. Conversations that used it keep their answers but can no longer ask about it." });
      if (!yes) { return; }
      remove.disabled = true;
      try {
        await del("/api/files/" + f.id);
        files = files.filter((x) => x.id !== f.id);
        draw();
        toast("File deleted");
      } catch (e) { toast(e.message, true); remove.disabled = false; }
    });
    return h("div.card.file",
      h("div.file-top",
        h("div.file-ico", icon(table ? "table" : "file")),
        h("div.grow", h("div.name", { title: f.name }, f.name),
          h("div.small.muted", (table ? "Table" : "Document") + " · " + fmtBytes(f.size) + " · added ", timeEl(f.created))),
        h("div.file-acts", h("a.btn.quiet.xs", { href: "/chat?file=" + encodeURIComponent(f.id) }, icon("chat"), "Ask about it"), remove)),
      table ? shapeView(f) : h("div.banner", icon("info"), h("div", h("p", "When you attach this document, its text is sealed like any message: private details are swapped for placeholders before anything leaves."))),
      h("div.stays-line", icon("lock"), table ? "All " + fmtBytes(f.size) + " of rows stay on this device, encrypted." : "The original file stays on this device, encrypted."));
  }

  function draw() {
    listHead.hidden = !files.length;
    if (!files.length) {
      clear(listEl, empty("table", "No files yet", "Add a spreadsheet, then ask about it in Chat. The AI writes the analysis from the column names; the analysis runs here, on the real rows.",
        h("button.btn.sm", { type: "button", onclick: () => input.click() }, icon("plus"), "Add a file")));
      return;
    }
    const tables = files.filter((f) => f.kind === "table").length;
    countEl.textContent = [plural(tables, "table"), plural(files.length - tables, "document")].join(" · ") + ", all kept on this device";
    const shown = show.kind ? files.filter((f) => (show.kind === "table") === (f.kind === "table")) : files;
    clear(listEl, shown.length ? h("div.pa-files", shown.map(card))
      : empty(show.kind === "table" ? "table" : "file", show.kind === "table" ? "No tables yet" : "No documents yet", show.kind === "table" ? "Add a CSV, Excel or SQLite file to ask questions about its rows." : "Add a text, PDF or Word file to attach it in Chat."));
  }

  async function addAll(list) {
    const all = Array.from(list);
    let done = 0;
    pick.disabled = true; headPick.disabled = true;
    for (const file of all) {
      progress.hidden = false;
      progress.textContent = "Reading " + file.name + " (" + (done + 1) + " of " + all.length + ")";
      try {
        const res = await uploadFile(file);
        files.unshift(res.file);
        draw();
      } catch (e) {
        toast(file.name + ": " + e.message, true);
      }
      done++;
    }
    progress.hidden = true;
    pick.disabled = false; headPick.disabled = false;
  }
  input.addEventListener("change", () => { addAll(input.files); input.value = ""; });
  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); if (e.dataTransfer.files.length) { addAll(e.dataTransfer.files); } });

  root.append(h("div.page.pa",
    h("div.page-head", h("div", h("h1", "Files"),
      h("p", "Spreadsheets and documents to ask about in Chat. The rows never leave this device: the AI sees only column names and types.")),
      h("div.pa-actions", headPick)),
    h("div.stack", drop, listHead, listEl)));

  try {
    files = (await get("/api/files")).files;
    draw();
  } catch (e) {
    clear(listEl, banner("warn", "alert", "Your files could not be loaded", e.message));
  }
}
