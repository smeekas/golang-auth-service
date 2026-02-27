package handlers

import "net/http"

const docsHTML = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Auth Service — API Docs</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #e2e8f0; line-height: 1.6; }
        .container { max-width: 900px; margin: 0 auto; padding: 2rem 1.5rem; }
        h1 { font-size: 2rem; font-weight: 700; margin-bottom: 0.25rem; color: #f8fafc; }
        .subtitle { color: #94a3b8; margin-bottom: 2.5rem; font-size: 1.05rem; }
        h2 { font-size: 1.3rem; font-weight: 600; margin: 2rem 0 1rem; color: #f8fafc; border-bottom: 1px solid #1e293b; padding-bottom: 0.5rem; }
        .badge { display: inline-block; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.7rem; font-weight: 700; font-family: monospace; text-transform: uppercase; margin-right: 0.5rem; min-width: 3.5rem; text-align: center; }
        .get { background: #065f46; color: #6ee7b7; }
        .post { background: #1e40af; color: #93c5fd; }
        .put { background: #92400e; color: #fcd34d; }
        .delete { background: #991b1b; color: #fca5a5; }
        .endpoint { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 1rem 1.25rem; margin-bottom: 0.75rem; }
        .endpoint-header { display: flex; align-items: center; gap: 0.5rem; }
        .path { font-family: 'SF Mono', 'Fira Code', monospace; font-size: 0.95rem; color: #f1f5f9; }
        .desc { color: #94a3b8; font-size: 0.85rem; margin-top: 0.4rem; margin-left: 4.5rem; }
        .auth-tag { font-size: 0.65rem; background: #7c3aed22; color: #a78bfa; border: 1px solid #7c3aed44; padding: 0.1rem 0.4rem; border-radius: 3px; margin-left: auto; }
        .section-note { background: #1e293b; border-left: 3px solid #3b82f6; padding: 0.75rem 1rem; border-radius: 0 6px 6px 0; margin-bottom: 1.5rem; font-size: 0.9rem; color: #94a3b8; }
        .section-note.cookie { border-left-color: #10b981; }
        .section-note.token { border-left-color: #f59e0b; }
        code { background: #1e293b; padding: 0.15rem 0.4rem; border-radius: 4px; font-size: 0.85rem; font-family: 'SF Mono', 'Fira Code', monospace; color: #e2e8f0; }
        .example { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 1rem 1.25rem; margin: 0.75rem 0; overflow-x: auto; }
        .example pre { font-family: 'SF Mono', 'Fira Code', monospace; font-size: 0.8rem; color: #cbd5e1; white-space: pre-wrap; word-break: break-all; }
        .example .label { font-size: 0.7rem; color: #64748b; text-transform: uppercase; font-weight: 600; margin-bottom: 0.4rem; letter-spacing: 0.05em; }
        table { width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: 0.85rem; }
        th { text-align: left; color: #94a3b8; font-weight: 600; padding: 0.5rem 0.75rem; border-bottom: 1px solid #334155; }
        td { padding: 0.5rem 0.75rem; border-bottom: 1px solid #1e293b; }
        td code { font-size: 0.8rem; }
        .footer { text-align: center; margin-top: 3rem; color: #475569; font-size: 0.8rem; }
    </style>
</head>
<body>
    <div class="container">
        <h1>🔐 Auth Service</h1>
        <p class="subtitle">Lightweight authentication microservice with cookie-based and token-based flows</p>

        <h2>🍪 Cookie-Based Auth <small style="font-weight:400;color:#64748b">— for web apps</small></h2>
        <div class="section-note cookie">
            Tokens are set as <code>HttpOnly</code>, <code>Secure</code>, <code>SameSite=Strict</code> cookies.
            The browser sends them automatically on every request.
        </div>

        <div class="endpoint">
            <div class="endpoint-header">
                <span class="badge post">POST</span>
                <span class="path">/api/auth/register</span>
            </div>
            <div class="desc">Register a new user. Sets auth cookies and returns user profile.</div>
        </div>

        <div class="endpoint">
            <div class="endpoint-header">
                <span class="badge post">POST</span>
                <span class="path">/api/auth/login</span>
            </div>
            <div class="desc">Login with email &amp; password. Sets auth cookies and returns user profile.</div>
        </div>

        <div class="endpoint">
            <div class="endpoint-header">
                <span class="badge post">POST</span>
                <span class="path">/api/auth/refresh</span>
            </div>
            <div class="desc">Refresh tokens using the <code>refresh_token</code> cookie (or JSON body). Rotates both cookies.</div>
        </div>

        <div class="endpoint">
            <div class="endpoint-header">
                <span class="badge post">POST</span>
                <span class="path">/api/auth/logout</span>
                <span class="auth-tag">🔒 Auth</span>
            </div>
            <div class="desc">Logout. Clears cookies, blacklists access token, and revokes refresh tokens.</div>
        </div>

        <div class="endpoint">
            <div class="endpoint-header">
                <span class="badge get">GET</span>
                <span class="path">/api/auth/me</span>
                <span class="auth-tag">🔒 Auth</span>
            </div>
            <div class="desc">Get current authenticated user's profile.</div>
        </div>

        <div class="endpoint">
            <div class="endpoint-header">
                <span class="badge put">PUT</span>
                <span class="path">/api/auth/password</span>
                <span class="auth-tag">🔒 Auth</span>
            </div>
            <div class="desc">Change password. Requires <code>old_password</code> and <code>new_password</code>.</div>
        </div>

        <h2>🔑 Token-Based Auth <small style="font-weight:400;color:#64748b">— for APIs &amp; mobile</small></h2>
        <div class="section-note token">
            Tokens are returned in the JSON response body. Send the access token as
            <code>Authorization: Bearer &lt;token&gt;</code> header on protected requests.
        </div>

        <div class="endpoint">
            <div class="endpoint-header">
                <span class="badge post">POST</span>
                <span class="path">/api/token/signup</span>
            </div>
            <div class="desc">Register a new user. Returns access &amp; refresh tokens in JSON.</div>
        </div>

        <div class="endpoint">
            <div class="endpoint-header">
                <span class="badge post">POST</span>
                <span class="path">/api/token/login</span>
            </div>
            <div class="desc">Login. Returns access &amp; refresh tokens in JSON.</div>
        </div>

        <div class="endpoint">
            <div class="endpoint-header">
                <span class="badge post">POST</span>
                <span class="path">/api/token/refresh</span>
            </div>
            <div class="desc">Refresh access token. Send <code>refresh_token</code> in JSON body.</div>
        </div>

        <div class="endpoint">
            <div class="endpoint-header">
                <span class="badge post">POST</span>
                <span class="path">/api/token/logout</span>
                <span class="auth-tag">🔒 Auth</span>
            </div>
            <div class="desc">Logout. Blacklists access token and revokes refresh tokens.</div>
        </div>

        <div class="endpoint">
            <div class="endpoint-header">
                <span class="badge get">GET</span>
                <span class="path">/api/token/me</span>
                <span class="auth-tag">🔒 Auth</span>
            </div>
            <div class="desc">Get current authenticated user's profile.</div>
        </div>

        <div class="endpoint">
            <div class="endpoint-header">
                <span class="badge put">PUT</span>
                <span class="path">/api/token/password</span>
                <span class="auth-tag">🔒 Auth</span>
            </div>
            <div class="desc">Change password. Requires <code>old_password</code> and <code>new_password</code>.</div>
        </div>

        <h2>📋 Request / Response Examples</h2>

        <div class="example">
            <div class="label">Register / Login — Request Body</div>
            <pre>{
  "email": "user@example.com",
  "username": "johndoe",     // register only
  "password": "securepass123"
}</pre>
        </div>

        <div class="example">
            <div class="label">Cookie Flow — Response (register/login)</div>
            <pre>HTTP/1.1 201 Created
Set-Cookie: access_token=eyJhbG...; Path=/; HttpOnly; Secure; SameSite=Strict
Set-Cookie: refresh_token=a1b2c3...; Path=/api/auth/refresh; HttpOnly; Secure; SameSite=Strict

{
  "id": "abc123",
  "email": "user@example.com",
  "username": "johndoe",
  "created_at": "2026-02-27T10:00:00Z",
  "updated_at": "2026-02-27T10:00:00Z"
}</pre>
        </div>

        <div class="example">
            <div class="label">Token Flow — Response (signup/login)</div>
            <pre>{
  "access_token": "eyJhbGciOiJIUzI1NiIs...",
  "refresh_token": "a1b2c3d4e5f6...",
  "token_type": "Bearer",
  "expires_in": 900
}</pre>
        </div>

        <div class="example">
            <div class="label">Change Password — Request Body</div>
            <pre>{
  "old_password": "securepass123",
  "new_password": "newsecurepass456"
}</pre>
        </div>

        <div class="example">
            <div class="label">Error Response</div>
            <pre>{
  "error": "auth_error",
  "message": "Invalid email or password"
}</pre>
        </div>

        <h2>⚙️ Configuration</h2>
        <table>
            <tr><th>Env Variable</th><th>Default</th><th>Description</th></tr>
            <tr><td><code>PORT</code></td><td><code>9090</code></td><td>Server listen port</td></tr>
            <tr><td><code>JWT_SECRET</code></td><td>—</td><td>JWT signing secret (required in production)</td></tr>
        </table>

        <h2>🏥 Health Check</h2>
        <div class="endpoint">
            <div class="endpoint-header">
                <span class="badge get">GET</span>
                <span class="path">/health</span>
            </div>
            <div class="desc">Returns <code>{"status":"ok"}</code> — used by Docker healthcheck.</div>
        </div>

        <p class="footer">Auth Service • In-Memory • Go</p>
    </div>
</body>
</html>`

func DocsHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte(docsHTML))
}
