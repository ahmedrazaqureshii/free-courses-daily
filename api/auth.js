// Decap CMS GitHub OAuth, step 1: send the admin to GitHub to sign in.
// Secrets come from Vercel environment variables only. Never put them in code.
const crypto = require("crypto");

module.exports = (req, res) => {
  const clientId = process.env.OAUTH_CLIENT_ID;
  if (!clientId) {
    res.status(500).send("OAUTH_CLIENT_ID is not set in Vercel environment variables.");
    return;
  }
  const state = crypto.randomBytes(16).toString("hex");
  res.setHeader("Set-Cookie", "decap_oauth_state=" + state + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600");
  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: "https://syedaresearchacademy.vercel.app/api/callback",
    scope: "repo,user",
    state: state,
  });
  res.writeHead(302, { Location: "https://github.com/login/oauth/authorize?" + params.toString() });
  res.end();
};
