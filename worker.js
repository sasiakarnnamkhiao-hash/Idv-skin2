export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const corsHeaders = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Authorization",
    };
    if (request.method === "OPTIONS") return new Response(null, { headers: corsHeaders });
    const json = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { ...corsHeaders, "Content-Type": "application/json" } });
    async function verifyAdmin(req) {
      const token = (req.headers.get("Authorization") || "").replace("Bearer ", "");
      if (!token || !env.ADMIN_PASSWORD || !env.JWT_SECRET) return false;
      const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(env.ADMIN_PASSWORD + env.JWT_SECRET));
      return token === Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
    }
    try {
      if (path === "/api/login" && request.method === "POST") {
        const { password } = await request.json();
        if (!env.ADMIN_PASSWORD || password !== env.ADMIN_PASSWORD) return json({ error: "รหัสผ่านไม่ถูกต้อง" }, 401);
        const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(env.ADMIN_PASSWORD + env.JWT_SECRET));
        return json({ token: Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("") });
      }
      if (path === "/api/catalog" && request.method === "GET") {
        const { results: characters } = await env.DB.prepare("SELECT * FROM characters ORDER BY name ASC").all();
        const { results: skins } = await env.DB.prepare("SELECT * FROM skins WHERE is_visible = 1 ORDER BY sort_order ASC, id DESC").all();
        return json({ characters, skins });
      }
      if (path.startsWith("/api/admin/") && !(await verifyAdmin(request))) return json({ error: "ไม่มีสิทธิ์เข้าถึง" }, 403);
      if (path === "/api/admin/all" && request.method === "GET") {
        const { results: characters } = await env.DB.prepare("SELECT * FROM characters ORDER BY name ASC").all();
        const { results: skins } = await env.DB.prepare("SELECT * FROM skins ORDER BY id DESC").all();
        return json({ characters, skins });
      }
      if (path === "/api/admin/characters" && request.method === "POST") {
        const { id, name, faction } = await request.json();
        if (id) await env.DB.prepare("UPDATE characters SET name = ?, faction = ? WHERE id = ?").bind(name.trim(), faction, id).run();
        else await env.DB.prepare("INSERT INTO characters (name, faction) VALUES (?, ?)").bind(name.trim(), faction).run();
        return json({ success: true });
      }
      if (path.startsWith("/api/admin/characters/") && request.method === "DELETE") {
        await env.DB.prepare("DELETE FROM characters WHERE id = ?").bind(path.split("/").pop()).run();
        return json({ success: true });
      }
      if (path === "/api/admin/upload" && request.method === "POST") {
        const { base64, folder, ext } = await request.json();
        if (!base64) return json({ error: "ไม่พบข้อมูลรูปภาพ" }, 400);
        const fileName = `images/${folder || "original"}/${Date.now()}-${crypto.randomUUID().slice(0, 8)}.${ext || "png"}`;
        const ghRes = await fetch(`https://api.github.com/repos/${env.GITHUB_OWNER}/${env.GITHUB_REPO}/contents/${fileName}`, {
          method: "PUT",
          headers: { Authorization: `Bearer ${env.GITHUB_TOKEN}`, "Content-Type": "application/json", "User-Agent": "Cloudflare-Worker-IDV" },
          body: JSON.stringify({ message: `Upload ${fileName}`, content: base64 }),
        });
        if (!ghRes.ok) return json({ error: await ghRes.text() }, 500);
        return json({ url: `https://cdn.jsdelivr.net/gh/${env.GITHUB_OWNER}/${env.GITHUB_REPO}@main/${fileName}` });
      }
      if (path === "/api/admin/skins" && request.method === "POST") {
        const { id, character_id, name, tier, thumb_url, original_url, is_visible } = await request.json();
        if (id) await env.DB.prepare("UPDATE skins SET character_id = ?, name = ?, tier = ?, thumb_url = ?, original_url = ?, is_visible = ? WHERE id = ?").bind(character_id, name.trim(), tier, thumb_url, original_url, is_visible ?? 1, id).run();
        else await env.DB.prepare("INSERT INTO skins (character_id, name, tier, thumb_url, original_url, is_visible) VALUES (?, ?, ?, ?, ?, ?)").bind(character_id, name.trim(), tier, thumb_url, original_url, is_visible ?? 1).run();
        return json({ success: true });
      }
      if (path.startsWith("/api/admin/skins/") && request.method === "DELETE") {
        await env.DB.prepare("DELETE FROM skins WHERE id = ?").bind(path.split("/").pop()).run();
        return json({ success: true });
      }
      return json({ error: "Not Found" }, 404);
    } catch (err) {
      return json({ error: err.message }, 500);
    }
  },
};
