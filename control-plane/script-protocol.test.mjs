import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { WebSocket } from 'ws';
import { isMutation, validateCommand } from './protocol.mjs';
import { createControlPlane } from './server.mjs';

test('validates script and guest inspection commands', () => {
  const upsert = validateCommand({
    command: 'upsert_script',
    args: {
      id: 'hide-banner',
      name: 'Hide Banner',
      package_name: 'com.example.app',
      enabled: true,
      ui_rules: [{ selector: { resource_id_contains: 'ad' }, action: { type: 'hide' } }],
    },
  });
  assert.equal(upsert.command, 'upsert_script');
  assert.equal(isMutation('upsert_script'), true);

  validateCommand({ command: 'list_scripts', args: { package_name: 'com.example.app' } });
  assert.equal(isMutation('list_scripts'), false);

  validateCommand({ command: 'set_script_enabled', args: { id: 'hide-banner', enabled: false } });
  assert.equal(isMutation('set_script_enabled'), true);

  validateCommand({ command: 'inspect_guest_ui', args: { max_nodes: 200, include_invisible: false } });
  assert.equal(isMutation('inspect_guest_ui'), false);

  validateCommand({ command: 'inspect_guest_classes', args: { query: 'MainActivity', limit: 50 } });
  assert.equal(isMutation('inspect_guest_classes'), false);

  validateCommand({ command: 'inspect_guest_libs', args: { library: 'libapp.so', symbol_filter: 'check' } });
  assert.equal(isMutation('inspect_guest_libs'), false);

  validateCommand({ command: 'inspect_guest_prefs', args: { prefs_name: 'app_prefs' } });
  assert.equal(isMutation('inspect_guest_prefs'), false);

  validateCommand({ command: 'upsert_script', args: { id: 'js-mod', script_js: 'ssl.unpin();' } });
  validateCommand({ command: 'inspect_guest_instances', args: { class_name: 'com.example.App', max_instances: 10 } });
  assert.equal(isMutation('inspect_guest_instances'), false);

  validateCommand({ command: 'invoke_guest_method', args: { class_name: 'com.example.Cfg', method_name: 'reset' } });
  assert.equal(isMutation('invoke_guest_method'), true);

  validateCommand({ command: 'inspect_guest_databases', args: { db_name: 'main.db', sql: 'SELECT * FROM cfg' } });
  assert.equal(isMutation('inspect_guest_databases'), false);

  validateCommand({ command: 'memory_maps', args: { filter: 'libapp' } });
  validateCommand({ command: 'memory_scan', args: { query: 'E0 03 ?? 2A', mode: 'aob', limit: 50 } });
  validateCommand({ command: 'memory_read_bytes', args: { address: '0x70001000', size: 64 } });
  assert.equal(isMutation('memory_scan'), false);

  validateCommand({ command: 'memory_write_bytes', args: { address: '0x70001000', hex: '1F2003D5', code_patch: true } });
  assert.equal(isMutation('memory_write_bytes'), true);

  validateCommand({ command: 'native_patch', args: { id: 'p1', library: 'libapp.so', offset: 4096, hex: '1F2003D5' } });
  validateCommand({ command: 'trace_start', args: { library: 'libapp.so', symbol_filter: 'check', ssl_tap: true } });
  validateCommand({ command: 'trace_read', args: { limit: 100 } });
  validateCommand({ command: 'trace_stop', args: {} });
  validateCommand({ command: 'get_native_trace', args: { limit: 50, clear: false } });
  validateCommand({ command: 'get_ssl_logs', args: { limit: 50, clear: true } });
  validateCommand({ command: 'eval_script', args: { script_js: 'memory.maps("libapp")' } });
  validateCommand({
    command: 'traffic_configure',
    args: { ssl_tap: true, ssl_unpin: true, keylog: true, certs: true, capture_http: true, capture_dns: true, libraries: ['libcronet.so', 'libil2cpp.so'] },
  });
  assert.equal(isMutation('traffic_configure'), true);
  validateCommand({
    command: 'traffic_read',
    args: { limit: 100, clear: false, include_keylog: true, include_certs: true, include_sockets: true, protocol: 'tls' },
  });
  assert.equal(isMutation('traffic_read'), false);
  validateCommand({ command: 'traffic_clear', args: {} });
  assert.equal(isMutation('traffic_clear'), true);
  validateCommand({ command: 'traffic_export_har', args: { run_id: '20261206-103520-1339', save_file: true, inline: false } });
  assert.equal(isMutation('traffic_export_har'), false);
  validateCommand({ command: 'runs_traffic', args: { run_id: '20261206-103520-1339', protocol: 'tls', limit: 50 } });
  assert.equal(isMutation('runs_traffic'), false);
  validateCommand({ command: 'runs_timeline', args: { run_id: '20261206-103520-1339', layers: 'core,sfi,network', last_ms: 5000, limit: 200 } });
  assert.equal(isMutation('runs_timeline'), false);
  validateCommand({ command: 'runs_maps', args: { run_id: '20261206-103520-1339', compare_run_id: '20261206-102651-80ac', sort: 'rwx', kind: 'so' } });
  assert.equal(isMutation('runs_maps'), false);
  validateCommand({ command: 'runs_export_html', args: { run_id: '20261206-103520-1339', save_file: true, inline: false } });
  assert.equal(isMutation('runs_export_html'), false);
  validateCommand({ command: 'plugins_install_preset', args: { preset_id: 'network_inspector', package_name: 'org.example.aurixdiag', ssl_unpin: true } });
  assert.equal(isMutation('plugins_install_preset'), true);
  validateCommand({ command: 'memory_pointer_chain', args: { library: 'libapp.so', offsets: ['0x1000', '0x18'], size: 8 } });
  assert.equal(isMutation('memory_pointer_chain'), false);
  validateCommand({
    command: 'memory_freeze',
    args: { action: 'set', id: 'gold', library: 'libapp.so', offsets: ['0x1000', '0x18'], value_type: 'i32', value: 9999 },
  });
  assert.equal(isMutation('memory_freeze'), true);
});

test('rejects invalid script commands with actionable details', () => {
  assert.throws(() => validateCommand({ command: 'upsert_script', args: { id: '../bad' } }), err => {
    assert.equal(err.reason, 'invalid_request');
    assert.match(err.details, /upsert_script/);
    return true;
  });
  assert.throws(() => validateCommand({ command: 'set_script_enabled', args: { id: 'ok', enabled: 'yes' } }));
  assert.throws(() => validateCommand({ command: 'inspect_guest_ui', args: { max_nodes: 9999 } }));
  assert.throws(() => validateCommand({
    command: 'install_hook_dex',
    args: { id: 'd1', entry_class: 'a.B', dex_base64: 'AAAA'.repeat(5), dex_artifact_id: 'art-1' },
  }));
});

test('validates dex_artifact_id and install_gms_apk', () => {
  validateCommand({
    command: 'upsert_script',
    args: { id: 'dex-mod', dex_entry_class: 'com.example.Mod', dex_artifact_id: 'dex-art-1' },
  });
  validateCommand({
    command: 'install_hook_dex',
    args: { id: 'hook-1', entry_class: 'com.example.Hook', dex_artifact_id: 'dex-art-1' },
  });
  validateCommand({
    command: 'install_gms_apk',
    args: { artifact_id: 'gms-art-1', user_id: 0 },
  });
});

test('MCP start_session, sticky lease_id, get_context, dex artifact grants, failure enrichment, and schema resources', async t => {
  const dataDir = await mkdtemp(join(tmpdir(), 'blackbox-mcp-context-'));
  const dev = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const { server, shutdown } = createControlPlane({
    data_dir: dataDir,
    device_keys: { 'dev-ctx': dev.publicKey.export({ format: 'pem', type: 'spki' }) },
    agent_tokens: { agent: 'agent-ctx-token' },
  });
  t.after(async () => {
    await shutdown();
    await rm(dataDir, { recursive: true, force: true });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = 'http://127.0.0.1:' + server.address().port;

  const post = (path, body, auth) => fetch(base + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(auth ? { Authorization: 'Bearer ' + auth } : {}) },
    body: JSON.stringify(body),
  });
  const challenge = await (await post('/v1/device-auth/challenge', { device_id: 'dev-ctx' })).json();
  const sig = sign('sha256', Buffer.from(challenge.nonce, 'base64url'), dev.privateKey).toString('base64url');
  const { access_token: deviceToken } = await (await post('/v1/device-auth/token', {
    device_id: 'dev-ctx', challenge_id: challenge.challenge_id, signature: sig,
  })).json();

  const ws = new WebSocket(base.replace('http', 'ws') + '/v1/device-stream', 'newblackbox.test.v1', {
    headers: { Authorization: 'Bearer ' + deviceToken },
  });
  t.after(() => ws.close());
  const rpc = msg => ws.send(JSON.stringify({ jsonrpc: '2.0', ...msg }));
  let lease = null;
  let epoch = 0;
  let downloadedDexSha = null;
  const shotBytes = Buffer.from([0xff, 0xd8, 0xff, 0xd9]);
  const shotSha = createHash('sha256').update(shotBytes).digest('hex');

  ws.on('message', async raw => {
    const msg = JSON.parse(raw);
    if (msg.id === 'hello') {
      epoch = msg.result.connection_epoch;
      rpc({ method: 'device.heartbeat', params: { ready: true, unready_reasons: [], quarantined: false } });
    } else if (msg.method === 'lease.open') {
      lease = msg.params;
      rpc({ id: msg.id, result: { accepted: true } });
      rpc({ method: 'device.heartbeat', params: { ready: true, unready_reasons: [], ...lease } });
    } else if (msg.method === 'lease.close') {
      lease = null;
      rpc({ id: msg.id, result: { cleaned: true } });
      rpc({ method: 'device.heartbeat', params: { ready: true, unready_reasons: [] } });
    } else if (msg.method === 'device.recover') {
      rpc({ id: msg.id, result: { recovered: true, quarantined: false } });
      rpc({ method: 'device.heartbeat', params: { ready: true, unready_reasons: [], quarantined: false } });
    } else if (msg.method === 'device.execute') {
      assert.equal(msg.params.connection_epoch, epoch);
      const p = msg.params;
      if (p.command === 'list_installed_apps') {
        rpc({ id: msg.id, result: { operation_id: p.operation_id, status: 'succeeded', value: { apps: [{ user_id: 0, package_name: 'com.demo.app' }], next_offset: null } } });
      } else if (p.command === 'attach_app') {
        rpc({ id: msg.id, result: { operation_id: p.operation_id, status: 'succeeded', value: { user_id: p.args.user_id, package_name: p.args.package_name, guest_generation: 1, window_id: 'win-1' } } });
      } else if (p.command === 'inspect_guest') {
        rpc({ id: msg.id, result: { operation_id: p.operation_id, status: 'succeeded', value: { package_name: 'com.demo.app', user_id: 0, window_status: 'focused' } } });
      } else if (p.command === 'list_scripts') {
        rpc({ id: msg.id, result: { operation_id: p.operation_id, status: 'succeeded', value: { scripts: [{ id: 's1', enabled: true }], restart_required: false } } });
      } else if (p.command === 'get_script_status') {
        rpc({ id: msg.id, result: { operation_id: p.operation_id, status: 'succeeded', value: { available: true, live_processes: [{ pid: 101 }] } } });
      } else if (p.command === 'get_ui_tree') {
        rpc({ id: msg.id, result: { operation_id: p.operation_id, status: 'succeeded', value: { window_id: 'win-1', revision: 1, nodes: [{ id: 'n1', text: 'OK' }] } } });
      } else if (p.command === 'screenshot') {
        const gRes = await post('/v1/device-artifact-grants', {
          ...lease, operation_id: p.operation_id, direction: 'upload', size: shotBytes.length, sha256: shotSha, content_type: 'image/jpeg',
        }, deviceToken);
        const grant = await gRes.json();
        await fetch(base + grant.path, { method: 'PUT', headers: { Authorization: 'Bearer ' + grant.grant }, body: shotBytes });
        rpc({ id: msg.id, result: { operation_id: p.operation_id, status: 'succeeded', value: { artifact_id: grant.artifact_id, width_px: 720, height_px: 1280 } } });
      } else if (p.command === 'get_logs') {
        rpc({ id: msg.id, result: { operation_id: p.operation_id, status: 'succeeded', value: { entries: [], logcat: 'W/Demo: warn' } } });
      } else if (p.command === 'get_failure_bundle') {
        rpc({ id: msg.id, result: { operation_id: p.operation_id, status: 'succeeded', value: { available: true, reason: 'guest_exited', logcat: 'FATAL EXCEPTION' } } });
      } else if (p.command === 'upsert_script') {
        const gRes = await post('/v1/device-artifact-grants', {
          ...lease, operation_id: p.operation_id, direction: 'download', artifact_id: p.args.dex_artifact_id,
        }, deviceToken);
        assert.equal(gRes.status, 201);
        const grant = await gRes.json();
        const dl = await fetch(base + grant.path, { headers: { Authorization: 'Bearer ' + grant.grant } });
        downloadedDexSha = createHash('sha256').update(Buffer.from(await dl.arrayBuffer())).digest('hex');
        rpc({ id: msg.id, result: { operation_id: p.operation_id, status: 'succeeded', value: { saved: true } } });
      } else if (p.command === 'eval_script') {
        rpc({ id: msg.id, error: { code: -32004, message: 'guest_exited', data: { reason: 'guest_exited', retryable: false, details: { signal: 11 } } } });
      } else {
        rpc({ id: msg.id, result: { operation_id: p.operation_id, status: 'succeeded', value: { ok: true } } });
      }
    }
  });

  await once(ws, 'open');
  rpc({
    id: 'hello',
    method: 'device.hello',
    params: {
      ready: true,
      unready_reasons: [],
      quarantined: false,
      capabilities: {
        commands: [
          'list_installed_apps', 'attach_app', 'inspect_guest', 'list_scripts', 'get_script_status',
          'get_ui_tree', 'screenshot', 'get_logs', 'get_failure_bundle', 'upsert_script', 'eval_script',
        ],
      },
    },
  });
  for (let i = 0; i < 30; i++) {
    const devs = await (await fetch(base + '/v1/devices?ready=true', { headers: { Authorization: 'Bearer agent-ctx-token' } })).json();
    if (devs.devices.length) break;
    await new Promise(r => setTimeout(r, 20));
  }

  const mcpCall = async (method, params = {}) => {
    const r = await fetch(base + '/mcp', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/event-stream',
        Authorization: 'Bearer agent-ctx-token',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    });
    assert.equal(r.status, 200);
    return r.json();
  };

  // Resources list & read
  const resources = await mcpCall('resources/list');
  assert(resources.result.resources.some(r => r.uri === 'blackbox://schemas/commands'));
  assert(resources.result.resources.some(r => r.uri === 'blackbox://schemas/script-v1'));
  const scriptDoc = await mcpCall('resources/read', { uri: 'blackbox://schemas/script-v1' });
  assert.equal(JSON.parse(scriptDoc.result.contents[0].text).format, 'newblackbox.script.v1');

  // Verify large (>256 KiB JSON) upload_dex_artifact succeeds over /mcp
  const largeDex = Buffer.alloc(240 * 1024, 0x42);
  const largeUpload = await mcpCall('tools/call', {
    name: 'upload_dex_artifact',
    arguments: { run_id: 'run-ctx', dex_base64: largeDex.toString('base64') },
  });
  const largeArt = JSON.parse(largeUpload.result.content[0].text);
  assert.equal(largeArt.kind, 'dex');
  assert.equal(largeArt.sha256, createHash('sha256').update(largeDex).digest('hex'));

  // One-call start_session
  const sessionRes = await mcpCall('tools/call', {
    name: 'start_session',
    arguments: { package_name: 'com.demo.app', run_id: 'run-ctx' },
  });
  const session = JSON.parse(sessionRes.result.content[0].text);
  assert.equal(session.lease.device_id, 'dev-ctx');
  assert.equal(session.guest.result.package_name, 'com.demo.app');
  assert.equal(session.ui_tree.result.window_id, 'win-1');

  // Sticky lease_id omitted on get_context
  const ctxRes = await mcpCall('tools/call', { name: 'get_context', arguments: {} });
  assert.equal(ctxRes.result.content[0].type, 'text');
  assert.equal(ctxRes.result.content[1].type, 'image');
  const ctx = JSON.parse(ctxRes.result.content[0].text);
  assert.equal(ctx.lease.id, session.lease.lease_id);
  assert.equal(ctx.scripts.result.scripts[0].id, 's1');
  assert.equal(ctx.logs.result.logcat, 'W/Demo: warn');

  // Upload DEX artifact & push via upsert_script without lease_id
  const dexBytes = Buffer.from('dex\n035\0fake-dex-payload');
  const dexSha = createHash('sha256').update(dexBytes).digest('hex');
  const dexUpload = await mcpCall('tools/call', {
    name: 'upload_dex_artifact',
    arguments: { run_id: 'run-ctx', dex_base64: dexBytes.toString('base64') },
  });
  const dexArtifact = JSON.parse(dexUpload.result.content[0].text);
  assert.equal(dexArtifact.kind, 'dex');

  const upsertRes = await mcpCall('tools/call', {
    name: 'upsert_script',
    arguments: { id: 'dex-script', dex_entry_class: 'com.demo.Hook', dex_artifact_id: dexArtifact.artifact_id },
  });
  assert.equal(JSON.parse(upsertRes.result.content[0].text).status, 'succeeded');
  assert.equal(downloadedDexSha, dexSha);

  // guest_exited enriches with failure_bundle automatically + forwards details
  const evalRes = await mcpCall('tools/call', {
    name: 'eval_script',
    arguments: { script_js: '1+1' },
  });
  const evalOut = JSON.parse(evalRes.result.content[0].text);
  assert.equal(evalOut.status, 'failed');
  assert.equal(evalOut.error.reason, 'guest_exited');
  assert.equal(evalOut.error.details.signal, 11);
  assert.equal(evalOut.failure_bundle.logcat, 'FATAL EXCEPTION');

  // Actionable error on competing lease open
  const busyRes = await post('/v1/leases', { run_id: 'run-other', ttl_s: 60 }, 'agent-ctx-token');
  assert.equal(busyRes.status, 409);
  const busyBody = await busyRes.json();
  assert.equal(busyBody.error, 'device_busy_or_unavailable');
  assert.equal(busyBody.details.devices[0].busy, true);
});
