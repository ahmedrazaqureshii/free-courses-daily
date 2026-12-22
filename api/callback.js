// Decap CMS GitHub OAuth, step 2: exchange the code for a token and hand it
// to the Decap window using the Decap postMessage handshake.
// Secrets come from Vercel environment variables only. Never put them in code.
module.exports = async (req, res) => {
  const clientId = process.env.OAUTH_CLIENT_ID;
  const clientSecret = process.env.OAUTH_CLIENT_SECRET;
  const code = req.query && req.query.code;
  const state = req.query && req.query.state;
  const cookie = (req.headers && req.headers.cookie) || "";
  const saved = (cookie.match(/decap_oauth_state=([a-f0-9]+)/) || [])[1];

  function page(status, payload) {
    const message = "authorization:github:" + status + ":" + JSON.stringify(payload);
    res.setHeader("Content-Type", "text/html; charset=utf-8");
    res.setHeader("Set-Cookie", "decap_oauth_state=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0");
    res.status(200).send(
      "<!doctype html><html><body><script>" +
      "(function(){function send(e){" +
      "if(e.origin!=='https://syedaresearchacademy.vercel.app')return;" +
      "window.opener.postMessage(" + JSON.stringify(message) + ",e.origin);" +
      "window.removeEventListener('message',send,false);}" +
      "window.addEventListener('message',send,false);" +
      "window.opener.postMessage('authorizing:github','*');})();" +
      "</script><p>Finishing sign in. You can close this window if it stays open.</p></body></html>"
    );
  }

  if (!clientId || !clientSecret) return page("error", { message: "OAuth environment variables are not set in Vercel." });
  if (!code) return page("error", { message: "No code returned by GitHub." });
  if (!saved || !state || saved !== state) return page("error", { message: "State check failed. Please try signing in again." });

  try {
    const r = await fetch("https://github.com/login/oauth/access_token", {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ client_id: clientId, client_secret: clientSecret, code: code, redirect_uri: "https://syedaresearchacademy.vercel.app/api/callback" }),
    });
    const data = await r.json();
    if (!data.access_token) return page("error", { message: data.error_description || "GitHub did not return a token." });
    return page("success", { token: data.access_token, provider: "github" });
  } catch (e) {
    return page("error", { message: "Token exchange failed. Please try again." });
  }
};
