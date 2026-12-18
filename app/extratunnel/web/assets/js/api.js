// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
/* Talking to the ExtraTunnel device. Everything goes to this same address; nothing here calls anywhere else. */
import { plain } from "./wording.js";

export class ApiError extends Error {
  constructor(message, status, data) {
    super(message);
    this.status = status;
    this.data = data || {};
  }
}

const OFFLINE = "This browser cannot reach the ExtraTunnel device right now. Check that it is running and try again.";
let onSignedOut = null;

/** Called when the device says the session has ended. */
export function whenSignedOut(fn) { onSignedOut = fn; }

async function readError(resp) {
  let data = null;
  try { data = await resp.json(); } catch (e) { /* not JSON */ }
  let message = data && typeof data.error === "string" ? data.error : null;
  if (!message && data && data.detail) {
    message = typeof data.detail === "string" ? data.detail : "The device did not accept that request.";
  }
  if (!message) {
    message = resp.status === 413 ? "That is too large to send." : "Something went wrong on the device (code " + resp.status + ").";
  }
  // The device words some errors for whoever maintains it. Show plain words; keep its own wording on the error.
  const said = plain(message);
  const error = new ApiError(said.text, resp.status, data);
  error.original = said.original;
  return error;
}

export async function api(path, opts = {}) {
  const method = opts.method || "GET";
  const headers = {};
  let body;
  if (method !== "GET") { headers["X-ET"] = "1"; }
  if (opts.form) {
    body = opts.form;
  } else if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.body);
  }
  let resp;
  try {
    resp = await fetch(path, { method, headers, body, credentials: "same-origin", cache: "no-store", signal: opts.signal });
  } catch (e) {
    if (e && e.name === "AbortError") { throw e; }
    throw new ApiError(OFFLINE, 0);
  }
  if (!resp.ok) {
    const error = await readError(resp);
    if (resp.status === 401 && !opts.quiet401 && onSignedOut) { onSignedOut(); }
    throw error;
  }
  if (opts.raw) { return resp; }
  try { return await resp.json(); } catch (e) { return {}; }
}

export const get = (path, opts) => api(path, opts);
export const post = (path, body, opts) => api(path, { ...opts, method: "POST", body: body === undefined ? {} : body });
export const put = (path, body) => api(path, { method: "PUT", body });
export const patch = (path, body) => api(path, { method: "PATCH", body });
export const del = (path) => api(path, { method: "DELETE" });

export function uploadFile(file) {
  const form = new FormData();
  form.append("file", file, file.name);
  return api("/api/files", { method: "POST", form });
}

/** Send a chat message and hand each event of the streamed answer to onEvent.
    The answer is a POST with a streamed body, so it is read piece by piece. */
export async function streamMessage(conversationId, payload, onEvent, signal) {
  const resp = await api("/api/conversations/" + encodeURIComponent(conversationId) + "/messages",
    { method: "POST", body: payload, raw: true, signal });
  const type = resp.headers.get("content-type") || "";
  if (!type.includes("event-stream") || !resp.body) {
    let data = {};
    try { data = await resp.json(); } catch (e) { /* ignore */ }
    throw new ApiError(data.error || "The device answered in a way this app does not understand.", resp.status, data);
  }
  await readEvents(resp, onEvent);
}

/** Read a streamed answer piece by piece and hand each event to onEvent. Lines that are not data (keep-alives) are skipped. */
export async function readEvents(resp, onEvent) {
  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  const flush = (block) => {
    const lines = block.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5).replace(/^ /, ""));
    if (!lines.length) { return; }
    let event;
    try { event = JSON.parse(lines.join("\n")); } catch (e) { return; }
    onEvent(event);
  };
  for (;;) {
    const { value, done } = await reader.read();
    if (done) { break; }
    buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");
    let cut;
    while ((cut = buffer.indexOf("\n\n")) >= 0) {
      flush(buffer.slice(0, cut));
      buffer = buffer.slice(cut + 2);
    }
  }
  buffer += decoder.decode();
  if (buffer.trim()) { flush(buffer); }
}

/** Open the live feed of requests going through the tunnel. Calls onOpen once the device has answered,
    and resolves when the device closes the stream. */
export async function streamLive(after, onEvent, signal, onOpen) {
  const resp = await api("/api/live?after=" + encodeURIComponent(after || 0), { raw: true, signal });
  const type = resp.headers.get("content-type") || "";
  if (!type.includes("event-stream") || !resp.body) { throw new ApiError("The device answered in a way this app does not understand.", 404); }
  if (onOpen) { onOpen(); }
  await readEvents(resp, onEvent);
}
