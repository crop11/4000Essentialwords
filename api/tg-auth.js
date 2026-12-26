// Telegram initData ni tekshiradi va Firebase custom token beradi.
// Netlify environment variables: BOT_TOKEN, FIREBASE_CLIENT_EMAIL, FIREBASE_PRIVATE_KEY
const crypto = require("crypto");
const b64 = o => Buffer.from(JSON.stringify(o)).toString("base64url");
const reply = (statusCode, body) => ({ statusCode, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" }, body: JSON.stringify(body) });

exports.handler = async event => {
  if (event.httpMethod !== "POST") return reply(405, { error: "method" });
  const { BOT_TOKEN, FIREBASE_CLIENT_EMAIL, FIREBASE_PRIVATE_KEY } = process.env;
  if (!BOT_TOKEN || !FIREBASE_CLIENT_EMAIL || !FIREBASE_PRIVATE_KEY) return reply(500, { error: "env" });
  try {
    const params = new URLSearchParams(JSON.parse(event.body).initData);
    const hash = params.get("hash") || "";
    params.delete("hash");
    const check = [...params].map(([k, v]) => `${k}=${v}`).sort().join("\n");
    const secret = crypto.createHmac("sha256", "WebAppData").update(BOT_TOKEN).digest();
    const good = crypto.createHmac("sha256", secret).update(check).digest("hex");
    if (hash.length !== good.length || !crypto.timingSafeEqual(Buffer.from(hash), Buffer.from(good))) return reply(401, { error: "signature" });
    const now = Math.floor(Date.now() / 1000);
    if (now - Number(params.get("auth_date")) > 86400) return reply(401, { error: "expired" });
    const user = JSON.parse(params.get("user"));
    const data = b64({ alg: "RS256", typ: "JWT" }) + "." + b64({
      iss: FIREBASE_CLIENT_EMAIL, sub: FIREBASE_CLIENT_EMAIL,
      aud: "https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit",
      iat: now, exp: now + 3600, uid: "tg:" + user.id
    });
    const key = FIREBASE_PRIVATE_KEY.replace(/\\n/g, "\n");
    const sig = crypto.createSign("RSA-SHA256").update(data).sign(key).toString("base64url");
    return reply(200, { token: data + "." + sig });
  } catch (e) {
    console.error(e.message);
    return reply(400, { error: "bad request" });
  }
};
