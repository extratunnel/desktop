// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Calls to the gateway's /api/sec. Every POST carries X-ET: 1 (the server refuses it otherwise).
export class ApiError extends Error {
  constructor(status, message, data) { super(message); this.status = status; this.data = data || {}; }
}
async function req(method, path, body) {
  let r;
  try {
    r = await fetch(path, { method, headers: body !== undefined ? { "content-type": "application/json", "x-et": "1" } : { "x-et": "1" },
      body: body !== undefined ? JSON.stringify(body) : undefined, credentials: "same-origin" });
  } catch (e) {
    throw new ApiError(0, "ExtraTunnel is not answering on this computer.");
  }
  let data = null;
  try { data = await r.json(); } catch (e) { data = null; }
  if (!r.ok) {
    const msg = (data && (data.error && (data.error.message || data.error)) ) || (data && data.message) || ("Error " + r.status);
    throw new ApiError(r.status, typeof msg === "string" ? msg : "Error " + r.status, data);
  }
  return data;
}
export const get = (p) => req("GET", p);
export const post = (p, b) => req("POST", p, b === undefined ? {} : b);
