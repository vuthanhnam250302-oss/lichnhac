export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const blockedPaths = ["/.git", "/.github", "/worker.js", "/wrangler.jsonc"];
    if (blockedPaths.some((p) => url.pathname.startsWith(p))) {
      return new Response("Not Found", { status: 404 });
    }

    // 1. Đăng nhập bằng WEB_PASSWORD (lưu phiên bằng Cookie bảo mật 1 năm)
    if (url.pathname === "/api/login" && request.method === "POST") {
      const expected = (env.WEB_PASSWORD || "").trim();
      if (!expected) {
        return jsonResponse({ ok: true, authRequired: false });
      }
      let body = {};
      try {
        body = await request.json();
      } catch (_) {}

      if (String(body.password || "") !== expected) {
        return jsonResponse({ ok: false, error: "Sai mật khẩu. Vui lòng thử lại." }, 401);
      }

      const token = await makeSessionToken(expected);
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "Set-Cookie": `lichnhac_auth=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=31536000`,
        },
      });
    }

    // 2. Đăng xuất
    if (url.pathname === "/api/logout" && request.method === "POST") {
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "Set-Cookie": "lichnhac_auth=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0",
        },
      });
    }

    // 3. Đọc / Ghi dữ liệu lịch từ Cloudflare KV
    if (url.pathname === "/api/data") {
      const authRequired = Boolean((env.WEB_PASSWORD || "").trim());
      const authed = await isAuthenticated(request, env);
      if (!authed) {
        return jsonResponse({ ok: false, authRequired: true, error: "Unauthorized" }, 401);
      }

      if (!env.LICHNHAC_KV) {
        if (request.method === "GET") {
          return jsonResponse({ ok: true, cloudEnabled: false, authRequired, data: null });
        }
        return jsonResponse(
          { ok: false, cloudEnabled: false, error: "Chưa gắn kho Cloudflare KV (LICHNHAC_KV)." },
          503
        );
      }

      if (request.method === "GET") {
        const raw = await env.LICHNHAC_KV.get("main_data");
        let data = null;
        if (raw) {
          try {
            data = JSON.parse(raw);
          } catch (_) {}
        }
        return jsonResponse({ ok: true, cloudEnabled: true, authRequired, data });
      }

      if (request.method === "PUT") {
        let body;
        try {
          body = await request.json();
        } catch (_) {
          return jsonResponse({ ok: false, error: "Dữ liệu không hợp lệ." }, 400);
        }
        if (!Array.isArray(body?.groups) || !Array.isArray(body?.events)) {
          return jsonResponse({ ok: false, error: "Thiếu danh sách groups hoặc events." }, 400);
        }

        const payload = {
          groups: body.groups,
          events: body.events,
          updatedAt: new Date().toISOString(),
        };
        await env.LICHNHAC_KV.put("main_data", JSON.stringify(payload));
        return jsonResponse({ ok: true, updatedAt: payload.updatedAt });
      }

      return new Response("Method Not Allowed", { status: 405 });
    }

    // 4. Trả về giao diện & file PWA tĩnh (index.html, manifest.json, sw.js, uauaua.png)
    return env.ASSETS.fetch(request);
  },
};

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

async function makeSessionToken(password) {
  const bytes = new TextEncoder().encode(`${password}::lichnhac_cloud_v1`);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function isAuthenticated(request, env) {
  const expected = (env.WEB_PASSWORD || "").trim();
  if (!expected) return true;
  const cookieHeader = request.headers.get("Cookie") || "";
  const match = cookieHeader.match(/(?:^|;\s*)lichnhac_auth=([a-f0-9]+)/i);
  if (!match) return false;
  const expectedToken = await makeSessionToken(expected);
  return match[1] === expectedToken;
}
