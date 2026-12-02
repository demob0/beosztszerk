// Beosztás szerkesztő – adattároló (Netlify függvény + Netlify Blobs)
// Az adatok a Netlify beépített tárhelyén (Blobs) vannak, nem kell hozzá külön fiók.
import { getStore } from "@netlify/blobs";
import { scryptSync, randomBytes, timingSafeEqual } from "node:crypto";

const J = (code, obj) =>
  new Response(JSON.stringify(obj), {
    status: code,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

function checkPassword(key, stored) {
  const parts = String(stored || "").split(":");
  if (parts.length !== 2) return false;
  const want = Buffer.from(parts[1], "hex");
  const got = scryptSync(key, parts[0], 32);
  return want.length === got.length && timingSafeEqual(want, got);
}

export default async (req) => {
  try {
    if (req.method !== "POST") {
      return new Response("A beosztás tárhelye működik.", {
        status: 200,
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    }
    // Kérés: művelet \n jelszó \n paraméter \n json
    const raw = await req.text();
    const p = raw.split("\n");
    const act = (p[0] || "").trim();
    const key = p[1] || "";
    const arg = p[2] || "";
    const json = p.slice(3).join("\n");

    const store = getStore({ name: "beosztas", consistency: "strong" });
    const auth = await store.get("auth");

    if (act === "ping") return J(200, { ok: true, writable: true, setup: !!auth });

    if (act === "setup") {
      if (auth) return J(409, { error: "exists" });
      if (key.length < 4) return J(400, { error: "short" });
      const salt = randomBytes(16).toString("hex");
      await store.set("auth", salt + ":" + scryptSync(key, salt, 32).toString("hex"));
      return J(200, { ok: true });
    }

    if (!auth) return J(409, { error: "nosetup" });
    if (!checkPassword(key, auth)) {
      await wait(500);
      return J(401, { error: "auth" });
    }

    const cur = await store.get("data", { type: "json" }); // { rev, data } vagy null
    const rev = cur && cur.rev ? cur.rev : 0;

    if (act === "poll") return J(200, { rev, changed: Number(arg) !== rev });
    if (act === "load") return J(200, cur || { rev: 0, data: null });

    if (act === "save") {
      let data;
      try {
        data = JSON.parse(json);
      } catch (e) {
        return J(400, { error: "bad" });
      }
      if (Number(arg) !== rev) return J(409, { error: "conflict", rev });
      if (cur) await store.setJSON("backup", cur);
      const next = rev + 1;
      await store.setJSON("data", { rev: next, data });
      return J(200, { ok: true, rev: next });
    }

    return J(400, { error: "bad" });
  } catch (e) {
    return J(500, { error: "server", msg: String((e && e.message) || e) });
  }
};
