const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const panel = require("../public/app.js");

const publicPath = path.join(__dirname, "..", "public");

test("panel defaults and installer configuration use 50 seats", () => {
  const root = path.join(__dirname, "..");
  const config = JSON.parse(fs.readFileSync(path.join(root, "config.example.json"), "utf8"));
  const installer = fs.readFileSync(path.join(root, "Install-Panel.ps1"), "utf8");
  const helpers = fs.readFileSync(path.join(root, "lib", "RdpHelpers.ps1"), "utf8");
  assert.equal(config.LicenseSeatLimit, 50);
  assert.match(installer, /\[int\]\$LicenseSeatLimit = 50/);
  assert.match(installer, /if \(\$existing -and \$PSBoundParameters\.ContainsKey\("LicenseSeatLimit"\)\) \{\s*\$config\.LicenseSeatLimit = \$LicenseSeatLimit/);
  assert.equal((helpers.match(/\[int\]\$LicenseSeatLimit = 50/g) || []).length, 2);
});

test("static entry point references only local scripts and styles", () => {
  const html = fs.readFileSync(path.join(publicPath, "index.html"), "utf8");
  for (const asset of ["styles.css", "app.js"]) {
    assert.ok(html.includes(`"/${asset}"`));
    assert.ok(fs.existsSync(path.join(publicPath, asset)));
  }
  assert.doesNotMatch(html, /https?:\/\//);
  for (const id of ["login-view", "app-view", "users-view", "sessions-view", "resources-view", "history-view", "history-search", "history-filter", "history-partial", "history-table", "action-dialog"]) {
    assert.ok(html.includes(`id="${id}"`), id);
  }
  assert.match(html, /<input id="history-partial" type="checkbox">/);
});

test("RDP history is wired to an authenticated route and scheduled sync", () => {
  const script = fs.readFileSync(path.join(__dirname, "..", "Start-Panel.ps1"), "utf8");
  const helpers = fs.readFileSync(path.join(__dirname, "..", "lib", "RdpHistory.ps1"), "utf8");
  assert.match(script, /Use-PodeScript -Path \$historyHelpersPath/);
  assert.match(script, /Add-PodeSchedule -Name "SyncRdpHistory" -Cron "\* \* \* \* \*"/);
  assert.match(script, /Add-PodeRoute -Method Get -Path "\/api\/history"[\s\S]+?StatusCode 401[\s\S]+?Sync-RdpHistory[\s\S]+?Get-RdpHistory/);
  assert.match(script, /\$exactText -notin @\("true", "false"\)/);
  assert.match(script, /Get-RdpHistory[^\r\n]+-Exact:\$exact/);
  assert.match(helpers, /EventID=21 or EventID=23 or EventID=24 or EventID=25/);
  assert.match(helpers, /Move-Item -LiteralPath \$temporary -Destination \$path -Force/);
  const html = fs.readFileSync(path.join(publicPath, "index.html"), "utf8");
  for (const id of ["history-previous", "history-next", "history-count"]) assert.ok(html.includes(`id="${id}"`), id);
  const js = fs.readFileSync(path.join(publicPath, "app.js"), "utf8");
  assert.match(js, /params\.set\("user", user\.trim\(\)\)/);
  assert.match(js, /if \(!partial\) params\.set\("exact", "true"\)/);
  assert.match(js, /params\.set\("action", action\)/);
  assert.match(js, /params\.set\("offset", String\(offset\)\)/);
  assert.match(js, /button\("Ver historial", \(\) => openUserHistory\(user\.userName\)\)/);
  assert.match(js, /button\("Ver historial", \(\) => openUserHistory\(session\.userName\)\)/);
  assert.match(js, /openUserHistory\(userName\) \{[\s\S]+?\$\("history-filter"\)\.value = ""[\s\S]+?\$\("history-partial"\)\.checked = false[\s\S]+?state\.historyOffset = 0[\s\S]+?changeView\("history"\)/);
});

test("history requests use exact users by default and allow explicit partial searches", () => {
  assert.equal(panel.historyQuery(" ana ", "", 0, false), "/api/history?user=ana&exact=true");
  assert.equal(panel.historyQuery("DOMAIN\\ana", "login", 50, false), "/api/history?user=DOMAIN%5Cana&exact=true&action=login&offset=50");
  assert.equal(panel.historyQuery("ana", "logout", 0, true), "/api/history?user=ana&action=logout");
  assert.equal(panel.historyQuery("  ", "", 0, false), "/api/history");
});

test("directory RDP group is optional and account routes use directory-aware helpers", () => {
  const root = path.join(__dirname, "..");
  const config = JSON.parse(fs.readFileSync(path.join(root, "config.example.json"), "utf8"));
  const installer = fs.readFileSync(path.join(root, "Install-Panel.ps1"), "utf8");
  const startup = fs.readFileSync(path.join(root, "Start-Panel.ps1"), "utf8");
  const js = fs.readFileSync(path.join(publicPath, "app.js"), "utf8");
  assert.equal(config.DirectoryRdpGroup, "");
  assert.match(installer, /PSBoundParameters\.ContainsKey\("DirectoryRdpGroup"\)/);
  assert.match(startup, /DirectoryRdpGroup\s*=\s*if/);
  assert.match(startup, /Get-PanelAccount -Name \$userName/);
  assert.match(startup, /New-PanelAccount -Name \$userName/);
  assert.match(startup, /Set-PanelAccountEnabled -Account \$lu -Enabled \$false/);
  assert.match(startup, /Set-PanelRdpAccess -Account \$lu -Grant \$false -DirectoryRdpGroup/);
  assert.match(js, /if \(user\.directory\) identity\.append\(text\("small", "Active Directory"\)\)/);
});

test("startup configures Pode sessions without unsupported SameSite parameters", () => {
  const script = fs.readFileSync(path.join(__dirname, "..", "Start-Panel.ps1"), "utf8");
  assert.doesNotMatch(script, /-SameSite\s+Strict/);
  assert.match(script, /-HttpOnly\s*`?\s*\r?\n\s*-Secure/);
  assert.match(script, /Remove-PodeSession\s*\r?\n\s*Set-PanelSessionCookieSameSite/);
  assert.match(script, /Set-PanelSessionCookieSameSite -Headers \$WebEvent\.Response\.Headers/);
});

test("session and local-account dates preserve Windows output without guessing the locale", () => {
  assert.equal(panel.date("01/02/2026 22:10"), "01/02/2026 22:10");
  assert.equal(panel.date(null), "Sin registro");
  assert.equal(panel.date("not a date"), "not a date");
  assert.notEqual(panel.date("2026-12-19T17:00:00.000Z"), "2026-12-19T17:00:00.000Z");
});

test("empty API collections and numeric values do not render fake data", () => {
  assert.deepEqual(panel.list(null), []);
  assert.deepEqual(panel.list({}), []);
  assert.deepEqual(panel.list([1]), [1]);
  assert.equal(panel.number(0), 0);
  assert.equal(panel.number(null), "—");
  assert.equal(panel.percent(0), "0%");
  assert.equal(panel.percent(undefined), "—");
});

test("API sends cookies and CSRF for writes and never for GET", async (t) => {
  t.mock.method(global, "fetch", async (url, options) => {
    assert.equal(url, "/api/users/ban");
    assert.equal(options.credentials, "same-origin");
    assert.equal(options.headers["X-CSRF-Token"], "token");
    assert.deepEqual(JSON.parse(options.body), { userName: "ana", durationMinutes: 30 });
    return new Response(JSON.stringify({ ok: true }), { headers: { "Content-Type": "application/json" } });
  });
  assert.deepEqual(await panel.request("/api/users/ban", { method: "POST", body: { userName: "ana", durationMinutes: 30 }, csrf: "token" }), { ok: true });
  global.fetch.mock.mockImplementation(async (url, options) => {
    assert.equal(options.headers["X-CSRF-Token"], undefined);
    return new Response("{}", { headers: { "Content-Type": "application/json" } });
  });
  await panel.request("/api/users");
});

test("API surfaces failures and expired authentication", async (t) => {
  t.mock.method(global, "fetch", async () => new Response(JSON.stringify({ error: "Sesión expirada" }), {
    status: 401, headers: { "Content-Type": "application/json" }
  }));
  await assert.rejects(panel.request("/api/users"), (error) => error.status === 401 && error.message === "Sesión expirada");
  global.fetch.mock.mockImplementation(async () => { throw new Error("offline"); });
  await assert.rejects(panel.request("/api/users"), /No se pudo conectar/);
});
