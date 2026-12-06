import { createHash, randomUUID } from 'node:crypto';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { z } from 'zod';
import { errorCodes, isMutation, RequestError, supportedCommands } from './protocol.mjs';

const id = z.string().regex(/^[A-Za-z0-9_.-]{1,100}$/);
const leaseIdSchema = id.optional().describe('Lease ID (optional: defaults to the active lease if only one exists).');
const nodeId = z.string().regex(/^[A-Za-z0-9_.#:-]{1,140}$/);
const ttl = z.number().int().min(15).max(600);
const inlineApkLimit = 64 * 1024;
const inlineDexLimit = 256 * 1024;

const selectorSchema = z.object({
  node_id: nodeId.optional(),
  resource_id: z.string().max(256).optional(),
  text: z.string().max(512).optional(),
  text_contains: z.string().max(512).optional(),
  description: z.string().max(512).optional(),
  description_contains: z.string().max(512).optional(),
  class_name: z.string().max(256).optional(),
  clickable: z.boolean().optional(),
  enabled: z.boolean().optional(),
  index: z.number().int().min(0).max(1000).optional(),
});

export async function serveMcp(req, res, body, requestBridge) {
  const server = new McpServer({ name: 'blackbox', version: '1.0.0' });
  const transport = new StreamableHTTPServerTransport({ enableJsonResponse: true });

  function tool(name, description, inputSchema, action) {
    server.registerTool(name, { description, inputSchema }, async input => {
      try {
        const value = await action(input);
        return value.content ? { content: value.content } : { content: [{ type: 'text', text: JSON.stringify(value) }] };
      } catch (error) {
        if (error instanceof RequestError) {
          const payload = error.details !== undefined
            ? JSON.stringify({ error: error.reason ?? error.message, details: error.details })
            : error.message;
          return { isError: true, content: [{ type: 'text', text: payload }] };
        }
        return { isError: true, content: [{ type: 'text', text: 'Control plane request failed' }] };
      }
    });
  }

  async function resolveLeaseId(leaseId) {
    if (leaseId && leaseId !== 'current') return leaseId;
    const { leases } = await requestBridge('/v1/leases');
    if (leases.length === 1) return leases[0].id;
    if (leases.length === 0) {
      throw new RequestError(409, 'no_active_lease', 'No active lease found. Call start_session or open_lease first.');
    }
    throw new RequestError(409, 'ambiguous_lease', {
      message: 'Multiple active leases exist; specify lease_id explicitly.',
      leases: leases.map(l => ({ lease_id: l.id, device_id: l.device_id, run_id: l.run_id })),
    });
  }

  async function execSync(leaseId, command, args = {}, timeoutMs = 30_000, waitMs = 30_000, idemKey = randomUUID()) {
    const resolvedLeaseId = await resolveLeaseId(leaseId);
    const boundedWait = Math.min(60_000, Math.max(0, waitMs));
    const op = await requestBridge(
      `/v1/leases/${resolvedLeaseId}/commands?wait_ms=${boundedWait}`,
      'POST',
      { command, args, timeout_ms: timeoutMs },
      { 'Idempotency-Key': idemKey },
      false,
      boundedWait + 5_000,
    );
    if (op?.status === 'failed' && command !== 'get_failure_bundle' &&
        ['guest_exited', 'guest_hung'].includes(op.error?.reason)) {
      try {
        const bundle = await requestBridge(
          `/v1/leases/${resolvedLeaseId}/commands?wait_ms=4000`,
          'POST',
          { command: 'get_failure_bundle', args: {}, timeout_ms: 4000 },
          { 'Idempotency-Key': randomUUID() },
          false,
          8_000,
        );
        if (bundle?.status === 'succeeded') op.failure_bundle = bundle.result;
      } catch {}
    }
    return op;
  }

  async function tryExec(leaseId, command, args = {}, timeoutMs = 10_000) {
    try {
      return await execSync(leaseId, command, args, timeoutMs, timeoutMs);
    } catch (error) {
      return {
        status: 'error',
        error: { reason: error instanceof RequestError ? (error.reason ?? error.message) : 'request_failed', details: error?.details },
      };
    }
  }

  server.registerResource(
    'blackbox-commands-schema',
    'blackbox://schemas/commands',
    { title: 'NewBlackbox Supported Commands', description: 'All bridge commands, read/mutation classification, and JSON-RPC error codes.', mimeType: 'application/json' },
    async () => ({
      contents: [{
        uri: 'blackbox://schemas/commands',
        mimeType: 'application/json',
        text: JSON.stringify({
          commands: supportedCommands.map(name => ({ command: name, mutating: isMutation(name) })),
          error_codes: errorCodes,
        }, null, 2),
      }],
    }),
  );

  server.registerResource(
    'blackbox-script-v1-schema',
    'blackbox://schemas/script-v1',
    { title: 'NewBlackbox Script v1 Schema', description: 'Reference for newblackbox.script.v1 ui_rules, behavior_rules, settings_schema, and Frida-compatible script_js APIs.', mimeType: 'application/json' },
    async () => ({
      contents: [{
        uri: 'blackbox://schemas/script-v1',
        mimeType: 'application/json',
        text: JSON.stringify({
          format: 'newblackbox.script.v1',
          ui_rule_actions: [
            'hide', 'invisible', 'collapse', 'show', 'set_text', 'replace_text', 'append_text',
            'set_text_color', 'set_text_size_sp', 'set_background_color', 'set_alpha',
            'set_padding_dp', 'set_margin_dp', 'set_size_dp', 'set_clickable', 'set_enabled',
            'block_click', 'auto_click', 'webview_eval_js', 'inject_banner',
          ],
          behavior_rule_types: {
            live_reload: ['shared_prefs', 'intent_guard', 'network_rule', 'java_hook', 'memory_patch', 'memory_freeze', 'ssl_unpin', 'ssl_tap'],
            startup_only: ['native_hook', 'native_probe', 'java_native_hook', 'bound_binder', 'service_method', 'build_field', 'uncaught_exception_guard'],
          },
          settings_types: ['boolean', 'string', 'int', 'float', 'choice', 'color'],
          script_js_globals: ['Java', 'Interceptor', 'Module', 'Memory', 'ssl', 'prefs', 'settings', 'log', 'console'],
        }, null, 2),
      }],
    }),
  );

  tool('list_devices', 'List enrolled BlackBox Android devices, readiness, unready reasons, and capabilities.', {
    ready: z.boolean().optional(),
  }, ({ ready }) => requestBridge('/v1/devices' + (ready ? '?ready=true' : '')));

  tool('list_leases', 'List currently active leases owned by this agent token.', {}, () => requestBridge('/v1/leases'));

  tool('recover_device', 'Attempt to recover a quarantined offline/idle BlackBox device.', {
    device_id: id,
  }, ({ device_id }) => requestBridge(`/v1/devices/${device_id}/recover`, 'POST', {}));

  tool('start_session', 'One-step agent session setup: optionally recovers a quarantined device, opens an auto-renewing lease, attaches/clones/launches the target package, and returns initial UI/guest context.', {
    device_id: id.optional(),
    run_id: id.optional(),
    package_name: z.string().min(1).max(160).optional(),
    user_id: z.number().int().min(0).max(19999).optional(),
    clone_from_host: z.boolean().default(false),
    launch: z.boolean().default(true),
    recover_if_quarantined: z.boolean().default(true),
    abi: z.string().min(1).max(32).optional(),
    min_api: z.number().int().min(1).max(100).optional(),
    ttl_s: ttl.default(120),
    wait_ms: z.number().int().min(0).max(30_000).default(2000),
    include_screenshot: z.boolean().default(false),
  }, async input => {
    const {
      device_id, run_id, package_name, user_id, clone_from_host, launch,
      recover_if_quarantined, abi, min_api, ttl_s, wait_ms, include_screenshot,
    } = input;
    if (recover_if_quarantined) {
      const devList = await requestBridge('/v1/devices');
      const candidates = (devList.devices ?? []).filter(d =>
        d.online && d.quarantined && !d.busy && (!device_id || d.device_id === device_id));
      for (const dev of candidates) {
        try { await requestBridge(`/v1/devices/${dev.device_id}/recover`, 'POST', {}); } catch {}
      }
    }
    const leaseBody = {
      run_id: run_id ?? `agent-${randomUUID().slice(0, 8)}`,
      ttl_s,
      wait_ms,
      auto_renew: true,
      ...(device_id ? { device_id } : {}),
      ...(abi ? { abi } : {}),
      ...(min_api !== undefined ? { min_api } : {}),
    };
    const lease = await requestBridge('/v1/leases', 'POST', leaseBody, {}, false, wait_ms + 10_000);
    const result = { lease };
    if (package_name) {
      let targetUser = user_id;
      if (clone_from_host) {
        result.attach = await execSync(lease.lease_id, 'clone_host_app', { package_name }, 45_000, 45_000);
      } else {
        if (targetUser === undefined) {
          const apps = await execSync(lease.lease_id, 'list_installed_apps', {}, 15_000, 15_000);
          const match = apps?.result?.apps?.find(a => a.package_name === package_name);
          if (!match) {
            result.installed_apps = apps?.result?.apps ?? [];
            result.hint = `Package '${package_name}' is not installed in BlackBox profiles; pass clone_from_host: true or install_apk.`;
            return result;
          }
          targetUser = match.user_id;
        }
        result.attach = await execSync(lease.lease_id, 'attach_app', { user_id: targetUser, package_name }, 15_000, 15_000);
      }
      if (launch && !result.attach?.result?.window_id) {
        result.launch = await execSync(lease.lease_id, 'launch', {}, 30_000, 30_000);
      }
      result.guest = await tryExec(lease.lease_id, 'inspect_guest', {}, 10_000);
      result.scripts = await tryExec(lease.lease_id, 'list_scripts', { package_name }, 10_000);
    }
    result.ui_tree = await tryExec(lease.lease_id, 'get_ui_tree', {}, 10_000);
    const content = [{ type: 'text', text: JSON.stringify(result) }];
    if (include_screenshot && result.ui_tree?.status === 'succeeded' && result.ui_tree.result?.window_id) {
      const shotOp = await tryExec(lease.lease_id, 'screenshot', {
        window_id: result.ui_tree.result.window_id, format: 'jpeg', max_width_px: 720,
      }, 15_000);
      if (shotOp?.status === 'succeeded' && shotOp.result?.artifact_id) {
        const img = await requestBridge(`/v1/artifacts/${shotOp.result.artifact_id}`, 'GET', undefined, {}, true);
        if (img?.content?.[0]) content.push(img.content[0]);
      }
    }
    return { content };
  });

  tool('open_lease', 'Open an exclusive test lease on a specific or auto-selected ready BlackBox device.', {
    device_id: id.optional(),
    run_id: id,
    ttl_s: ttl.default(120),
    abi: z.string().min(1).max(32).optional(),
    min_api: z.number().int().min(1).max(100).optional(),
    required_commands: z.array(id).max(64).optional(),
    wait_ms: z.number().int().min(0).max(30_000).default(0),
    auto_renew: z.boolean().default(true),
    max_duration_s: z.number().int().min(15).max(14_400).optional(),
  }, input => requestBridge('/v1/leases', 'POST', input, {}, false, (input.wait_ms ?? 0) + 10_000));

  tool('renew_lease', 'Renew a BlackBox test lease.', {
    lease_id: leaseIdSchema, ttl_s: ttl.default(120),
  }, async ({ lease_id, ttl_s }) => requestBridge(`/v1/leases/${await resolveLeaseId(lease_id)}/renew`, 'POST', { ttl_s }));

  tool('close_lease', 'Close the lease and clean up its test guest.', {
    lease_id: leaseIdSchema,
  }, async ({ lease_id }) => requestBridge(`/v1/leases/${await resolveLeaseId(lease_id)}`, 'DELETE'));

  tool('run_command', 'Queue a command for the test guest. Optionally wait synchronously via wait_ms.', {
    lease_id: leaseIdSchema, command: id, args: z.record(z.string(), z.unknown()).default({}),
    timeout_ms: z.number().int().min(100).max(120_000).optional(),
    wait_ms: z.number().int().min(0).max(60_000).optional(),
    idempotency_key: id.optional(),
  }, async ({ lease_id, idempotency_key, wait_ms, ...input }) =>
    requestBridge(
      `/v1/leases/${await resolveLeaseId(lease_id)}/commands` + (wait_ms !== undefined ? `?wait_ms=${wait_ms}` : ''),
      'POST',
      input,
      { 'Idempotency-Key': idempotency_key ?? randomUUID() },
      false,
      (wait_ms ?? 0) + 15_000,
    ));

  tool('execute_command', 'Execute a bridge command and wait synchronously for its terminal result.', {
    lease_id: leaseIdSchema, command: id, args: z.record(z.string(), z.unknown()).default({}),
    timeout_ms: z.number().int().min(100).max(120_000).default(30_000),
    wait_ms: z.number().int().min(100).max(60_000).default(30_000),
    idempotency_key: id.optional(),
  }, ({ lease_id, command, args, timeout_ms, wait_ms, idempotency_key }) =>
    execSync(lease_id, command, args, timeout_ms, wait_ms, idempotency_key ?? randomUUID()));

  tool('get_operation', 'Read the status or result of a queued command.', {
    operation_id: id, wait_ms: z.number().int().min(0).max(60_000).default(5000),
  }, ({ operation_id, wait_ms }) =>
    requestBridge(`/v1/operations/${operation_id}?wait_ms=${wait_ms}`, 'GET', undefined, {}, false, wait_ms + 5_000));

  tool('list_test_hooks', 'List saved test fixtures for the APK in this lease, and which are loaded in its live processes.', {
    lease_id: leaseIdSchema,
  }, ({ lease_id }) => execSync(lease_id, 'list_test_hooks'));

  tool('set_test_hook', 'Pause or resume mock location or offline mode for the selected test APK. Changes apply when the guest starts fresh. Supply the scope from list_test_hooks.', {
    lease_id: leaseIdSchema,
    scope: id,
    hook: z.enum(['mock_location', 'offline']),
    enabled: z.boolean(),
    location: z.object({
      latitude: z.number().min(-90).max(90),
      longitude: z.number().min(-180).max(180),
    }).optional(),
    idempotency_key: id.optional(),
  }, ({ lease_id, idempotency_key, ...args }) => execSync(
    lease_id, 'set_test_hook', args, 30_000, 30_000, idempotency_key ?? randomUUID(),
  ));

  tool('restart_test_guest', 'Stop and relaunch the APK in this lease to apply staged test fixtures. Supply the scope from list_test_hooks.', {
    lease_id: leaseIdSchema,
    scope: id,
    idempotency_key: id.optional(),
  }, ({ lease_id, scope, idempotency_key }) => execSync(
    lease_id, 'restart_test_guest', { scope }, 30_000, 30_000, idempotency_key ?? randomUUID(),
  ));

  tool('stop_test_guest', 'Stop the selected test APK and leave it closed. Supply the scope from list_test_hooks.', {
    lease_id: leaseIdSchema,
    scope: id,
    idempotency_key: id.optional(),
  }, ({ lease_id, scope, idempotency_key }) => execSync(
    lease_id, 'stop_test_guest', { scope }, 30_000, 30_000, idempotency_key ?? randomUUID(),
  ));

  tool('get_screenshot', 'Read a screenshot artifact returned by a successful screenshot command.', {
    artifact_id: id,
  }, ({ artifact_id }) => requestBridge(`/v1/artifacts/${artifact_id}`, 'GET', undefined, {}, true));

  tool('upload_small_apk', 'Upload a small test APK as base64. Use stage_apk or HTTP artifacts for larger APKs.', {
    run_id: id, apk_base64: z.string().max(Math.ceil(inlineApkLimit / 3) * 4),
  }, ({ run_id, apk_base64 }) => {
    const bytes = Buffer.from(apk_base64, 'base64');
    if (!bytes.length || bytes.length > inlineApkLimit || bytes.toString('base64') !== apk_base64) {
      throw new RequestError(400, 'invalid_apk_base64');
    }
    return requestBridge(`/v1/runs/${run_id}/artifacts`, 'POST', bytes, {
      'Content-Type': 'application/vnd.android.package-archive',
      'X-Content-SHA256': createHash('sha256').update(bytes).digest('hex'),
    });
  });

  tool('upload_dex_artifact', 'Upload a compiled .dex module as base64 to obtain a dex_artifact_id for upsert_script or install_hook_dex (avoids 256 KiB RPC frame limits).', {
    run_id: id, dex_base64: z.string().max(Math.ceil(inlineDexLimit / 3) * 4 + 8),
  }, ({ run_id, dex_base64 }) => {
    const clean = dex_base64.replace(/\s+/g, '');
    const bytes = Buffer.from(clean, 'base64');
    if (!bytes.length || bytes.length > inlineDexLimit || bytes.toString('base64') !== clean) {
      throw new RequestError(400, 'invalid_dex_base64');
    }
    return requestBridge(`/v1/runs/${run_id}/artifacts`, 'POST', bytes, {
      'Content-Type': 'application/octet-stream',
      'X-Content-SHA256': createHash('sha256').update(bytes).digest('hex'),
    });
  });

  tool('stage_apk', 'Stage a large APK from an allowlisted server path or HTTPS artifact URL.', {
    run_id: id,
    path: z.string().min(1).max(2048).optional(),
    url: z.string().min(1).max(2048).optional(),
    sha256: z.string().regex(/^[0-9a-f]{64}$/).optional(),
  }, ({ run_id, ...body }) =>
    requestBridge(`/v1/runs/${run_id}/artifacts/stage`, 'POST', body, {}, false, 60_000));

  tool('get_context', 'Gather comprehensive situational context in one round-trip: lease & device readiness, attached guest metadata, UI tree + inline screenshot, active scripts & hit status, recent warnings/logs, failure bundle, and optional network logs.', {
    lease_id: leaseIdSchema,
    include_ui: z.boolean().default(true),
    include_screenshot: z.boolean().default(true),
    include_logs: z.boolean().default(true),
    include_scripts: z.boolean().default(true),
    include_failure_bundle: z.boolean().default(true),
    include_network: z.boolean().default(false),
    max_width_px: z.number().int().min(64).max(1920).default(720),
    format: z.enum(['jpeg', 'webp']).default('jpeg'),
  }, async ({
    lease_id, include_ui, include_screenshot, include_logs,
    include_scripts, include_failure_bundle, include_network, max_width_px, format,
  }) => {
    const resolvedLease = await resolveLeaseId(lease_id);
    const [{ leases }, { devices }] = await Promise.all([
      requestBridge('/v1/leases'),
      requestBridge('/v1/devices'),
    ]);
    const lease = leases.find(l => l.id === resolvedLease) ?? null;
    const device = lease ? (devices.find(d => d.device_id === lease.device_id) ?? null) : null;
    const ctx = {
      lease,
      device: device ? {
        device_id: device.device_id, online: device.online, ready: device.ready,
        unready_reasons: device.unready_reasons, quarantined: device.quarantined,
        can_launch_background: device.can_launch_background, runner_visible: device.runner_visible,
      } : null,
      guest: await tryExec(resolvedLease, 'inspect_guest', {}, 10_000),
    };
    let imageBlock = null;
    if (include_ui) {
      ctx.ui_tree = await tryExec(resolvedLease, 'get_ui_tree', {}, 12_000);
      if (include_screenshot && ctx.ui_tree?.status === 'succeeded' && ctx.ui_tree.result?.window_id) {
        const shotOp = await tryExec(resolvedLease, 'screenshot', {
          window_id: ctx.ui_tree.result.window_id, format, max_width_px,
        }, 15_000);
        ctx.screenshot = shotOp;
        if (shotOp?.status === 'succeeded' && shotOp.result?.artifact_id) {
          const img = await requestBridge(`/v1/artifacts/${shotOp.result.artifact_id}`, 'GET', undefined, {}, true);
          imageBlock = img?.content?.[0] ?? null;
        }
      }
    }
    if (include_scripts) {
      const pkg = ctx.guest?.result?.package_name;
      ctx.scripts = await tryExec(resolvedLease, 'list_scripts', pkg ? { package_name: pkg } : {}, 10_000);
      ctx.script_status = await tryExec(resolvedLease, 'get_script_status', pkg ? { package_name: pkg } : {}, 10_000);
    }
    if (include_logs) {
      ctx.logs = await tryExec(resolvedLease, 'get_logs', { limit: 40, min_level: 'W' }, 10_000);
    }
    if (include_failure_bundle) {
      ctx.failure_bundle = await tryExec(resolvedLease, 'get_failure_bundle', {}, 6_000);
    }
    if (include_network) {
      ctx.network_logs = await tryExec(resolvedLease, 'get_network_logs', { limit: 50 }, 10_000);
    }
    const content = [{ type: 'text', text: JSON.stringify(ctx) }];
    if (imageBlock) content.push(imageBlock);
    return { content };
  });

  tool('observe', 'Inspect current guest UI tree, optional screenshot (returned inline), logs, notifications, guest info, and active scripts in one call.', {
    lease_id: leaseIdSchema,
    include_screenshot: z.boolean().default(true),
    include_logs: z.boolean().default(false),
    include_notifications: z.boolean().default(false),
    include_guest: z.boolean().default(false),
    include_scripts: z.boolean().default(false),
    include_failure_bundle: z.boolean().default(false),
    max_width_px: z.number().int().min(64).max(1920).default(720),
    format: z.enum(['jpeg', 'webp']).default('jpeg'),
  }, async ({
    lease_id, include_screenshot, include_logs, include_notifications,
    include_guest, include_scripts, include_failure_bundle, max_width_px, format,
  }) => {
    const resolvedLease = await resolveLeaseId(lease_id);
    const uiOp = await execSync(resolvedLease, 'get_ui_tree', {}, 15_000, 15_000);
    const summary = { ui_tree: uiOp };
    let imageBlock = null;
    if (include_screenshot && uiOp?.status === 'succeeded' && uiOp.result?.window_id) {
      const shotOp = await execSync(resolvedLease, 'screenshot', {
        window_id: uiOp.result.window_id, format, max_width_px,
      }, 15_000, 15_000);
      summary.screenshot = shotOp;
      if (shotOp?.status === 'succeeded' && shotOp.result?.artifact_id) {
        const img = await requestBridge(`/v1/artifacts/${shotOp.result.artifact_id}`, 'GET', undefined, {}, true);
        imageBlock = img?.content?.[0] ?? null;
      }
    }
    if (include_guest) {
      summary.guest = await tryExec(resolvedLease, 'inspect_guest', {}, 10_000);
    }
    if (include_scripts) {
      summary.scripts = await tryExec(resolvedLease, 'get_script_status', {}, 10_000);
    }
    if (include_logs) {
      summary.logs = await execSync(resolvedLease, 'get_logs', { limit: 50 }, 10_000, 10_000);
    }
    if (include_notifications) {
      summary.notifications = await execSync(resolvedLease, 'get_notifications', {}, 10_000, 10_000);
    }
    if (include_failure_bundle) {
      summary.failure_bundle = await tryExec(resolvedLease, 'get_failure_bundle', {}, 6_000);
    }
    const content = [{ type: 'text', text: JSON.stringify(summary) }];
    if (imageBlock) content.push(imageBlock);
    return { content };
  });

  tool('screenshot', 'Capture a screenshot of the active guest window and return it inline.', {
    lease_id: leaseIdSchema,
    window_id: id.optional(),
    format: z.enum(['jpeg', 'webp']).default('jpeg'),
    max_width_px: z.number().int().min(64).max(1920).default(1080),
  }, async ({ lease_id, window_id, format, max_width_px }) => {
    const resolvedLease = await resolveLeaseId(lease_id);
    const args = { format, max_width_px };
    if (window_id !== undefined) args.window_id = window_id;
    const op = await execSync(resolvedLease, 'screenshot', args, 15_000, 15_000);
    const content = [{ type: 'text', text: JSON.stringify(op) }];
    if (op?.status === 'succeeded' && op.result?.artifact_id) {
      const img = await requestBridge(`/v1/artifacts/${op.result.artifact_id}`, 'GET', undefined, {}, true);
      if (img?.content?.[0]) content.push(img.content[0]);
    }
    return { content };
  });

  tool('get_ui_tree', 'Inspect current guest UI accessibility/view tree.', {
    lease_id: leaseIdSchema,
    window_id: id.optional(),
    since_revision: z.number().int().min(0).optional(),
    include_layout_wrappers: z.boolean().optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'get_ui_tree', args, 15_000, 15_000));

  tool('tap', 'Tap a UI element by selector, node_id, pixel coordinates, or normalized [0..1] coordinates.', {
    lease_id: leaseIdSchema,
    window_id: id.optional(),
    revision: z.number().int().min(0).optional(),
    node_id: nodeId.optional(),
    selector: selectorSchema.optional(),
    x_px: z.number().int().min(0).max(16384).optional(),
    y_px: z.number().int().min(0).max(16384).optional(),
    x_norm: z.number().min(0).max(1).optional(),
    y_norm: z.number().min(0).max(1).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'tap', args, 15_000, 15_000));

  tool('long_press', 'Long-press a UI element by selector, node_id, pixel coords, or normalized coords.', {
    lease_id: leaseIdSchema,
    window_id: id.optional(),
    revision: z.number().int().min(0).optional(),
    node_id: nodeId.optional(),
    selector: selectorSchema.optional(),
    x_px: z.number().int().min(0).max(16384).optional(),
    y_px: z.number().int().min(0).max(16384).optional(),
    x_norm: z.number().min(0).max(1).optional(),
    y_norm: z.number().min(0).max(1).optional(),
    duration_ms: z.number().int().min(300).max(5000).default(700),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'long_press', args, 15_000, 15_000));

  tool('set_text', 'Focus an input field (optional selector/node_id) and set or append text.', {
    lease_id: leaseIdSchema,
    window_id: id.optional(),
    revision: z.number().int().min(0).optional(),
    node_id: nodeId.optional(),
    selector: selectorSchema.optional(),
    text: z.string().max(4096),
    replace: z.boolean().default(true),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'set_text', args, 15_000, 15_000));

  tool('type', 'Type text into the focused field or matching selector/node_id.', {
    lease_id: leaseIdSchema,
    window_id: id.optional(),
    revision: z.number().int().min(0).optional(),
    node_id: nodeId.optional(),
    selector: selectorSchema.optional(),
    text: z.string().max(4096),
    clear: z.boolean().optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'type', args, 15_000, 15_000));

  tool('key', 'Send a navigation or editing key event to the active guest window.', {
    lease_id: leaseIdSchema,
    window_id: id.optional(),
    revision: z.number().int().min(0).optional(),
    key: z.enum(['back', 'enter', 'delete', 'tab', 'up', 'down', 'left', 'right']),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'key', args, 15_000, 15_000));

  tool('swipe', 'Swipe across the active window using pixel or normalized [0..1] coordinates.', {
    lease_id: leaseIdSchema,
    window_id: id.optional(),
    revision: z.number().int().min(0).optional(),
    from_px: z.array(z.number().int().min(0).max(16384)).length(2).optional(),
    to_px: z.array(z.number().int().min(0).max(16384)).length(2).optional(),
    from_norm: z.array(z.number().min(0).max(1)).length(2).optional(),
    to_norm: z.array(z.number().min(0).max(1)).length(2).optional(),
    duration_ms: z.number().int().min(50).max(2000).default(300),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'swipe', args, 15_000, 15_000));

  tool('scroll_to', 'Scroll until a UI element matching selector becomes visible.', {
    lease_id: leaseIdSchema,
    window_id: id.optional(),
    selector: selectorSchema,
    direction: z.enum(['down', 'up', 'left', 'right']).default('down'),
    max_swipes: z.number().int().min(1).max(20).default(6),
    container_node_id: nodeId.optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'scroll_to', args, 30_000, 32_000));

  tool('wait_for', 'Wait on-device for a UI selector, text, activity, disappearance (gone), or UI idle.', {
    lease_id: leaseIdSchema,
    selector: selectorSchema.optional(),
    text: z.string().max(512).optional(),
    text_contains: z.string().max(512).optional(),
    resource_id: z.string().max(256).optional(),
    description: z.string().max(512).optional(),
    activity_name: z.string().max(256).optional(),
    gone: z.boolean().optional(),
    idle_ms: z.number().int().min(100).max(10_000).optional(),
    timeout_ms: z.number().int().min(100).max(60_000).default(10_000),
    poll_ms: z.number().int().min(50).max(2000).default(200),
  }, ({ lease_id, ...args }) =>
    execSync(lease_id, 'wait_for', args, Math.min(120_000, args.timeout_ms + 2000), Math.min(60_000, args.timeout_ms + 2000)));

  tool('run_steps', 'Run a deterministic sequence of UI steps on the device in a single round trip.', {
    lease_id: leaseIdSchema,
    steps: z.array(z.object({
      command: z.string().min(1).max(64),
      args: z.record(z.string(), z.unknown()).default({}),
    })).min(1).max(32),
    stop_on_error: z.boolean().default(true),
    capture_on_failure: z.boolean().default(true),
    timeout_ms: z.number().int().min(100).max(120_000).default(60_000),
  }, ({ lease_id, timeout_ms, ...args }) =>
    execSync(lease_id, 'run_steps', args, timeout_ms, Math.min(60_000, timeout_ms)));

  tool('export_recording', 'Export succeeded operations from a lease as a portable replayable JSON test spec.', {
    lease_id: leaseIdSchema,
    include_reads: z.boolean().default(false),
  }, async ({ lease_id, include_reads }) =>
    requestBridge(`/v1/leases/${await resolveLeaseId(lease_id)}/recording` + (include_reads ? '?include_reads=true' : '')));

  tool('replay_recording', 'Replay a recorded step list against an active lease, capturing a failure bundle on error.', {
    lease_id: leaseIdSchema,
    steps: z.array(z.object({
      command: z.string().min(1).max(64),
      args: z.record(z.string(), z.unknown()).default({}),
      timeout_ms: z.number().int().min(100).max(120_000).optional(),
    })).min(1).max(100),
    stop_on_error: z.boolean().default(true),
    step_timeout_ms: z.number().int().min(100).max(120_000).default(30_000),
  }, async ({ lease_id, ...body }) =>
    requestBridge(`/v1/leases/${await resolveLeaseId(lease_id)}/replay`, 'POST', body, {}, false, 120_000));

  tool('list_installed_apps', 'List virtualized apps installed across BlackBox user profiles.', {
    lease_id: leaseIdSchema,
    user_id: z.number().int().min(0).max(2147483647).optional(),
    offset: z.number().int().min(0).max(2147483647).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'list_installed_apps', args, 15_000, 15_000));

  tool('attach_app', 'Attach the active lease to an existing BlackBox virtual app profile.', {
    lease_id: leaseIdSchema,
    user_id: z.number().int().min(0).max(2147483647),
    package_name: id,
  }, ({ lease_id, ...args }) => execSync(lease_id, 'attach_app', args, 15_000, 15_000));

  tool('list_host_apps', 'List apps installed on the host Android device available to clone into BlackBox.', {
    lease_id: leaseIdSchema,
    query: z.string().max(128).optional(),
    offset: z.number().int().min(0).max(2147483647).optional(),
    include_system: z.boolean().optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'list_host_apps', args, 15_000, 15_000));

  tool('clone_host_app', 'Clone a host-installed package into the lease virtual test user.', {
    lease_id: leaseIdSchema,
    package_name: id,
  }, ({ lease_id, ...args }) => execSync(lease_id, 'clone_host_app', args, 60_000, 60_000));

  tool('install_apk', 'Install an uploaded/staged APK (and optional split APKs) into the lease virtual user.', {
    lease_id: leaseIdSchema,
    artifact_id: id,
    split_artifact_ids: z.array(id).min(1).max(16).optional(),
    replace: z.boolean().optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'install_apk', args, 120_000, 60_000));

  tool('launch', 'Launch the selected/attached virtual app in this lease (optionally with deep-link intent or rejection check).', {
    lease_id: leaseIdSchema,
    component: z.string().min(1).max(256).optional(),
    action: z.string().min(1).max(256).optional(),
    data_uri: z.string().min(1).max(2048).optional(),
    mime_type: z.string().min(1).max(128).optional(),
    categories: z.array(z.string().min(1).max(128)).max(8).optional(),
    extras: z.record(z.string(), z.union([z.string(), z.boolean(), z.number()])).optional(),
    clear_task: z.boolean().optional(),
    wait_for_window: z.boolean().optional(),
    environment_rejection_text: z.string().min(1).max(512).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'launch', args, 30_000, 30_000));

  tool('stop', 'Stop all running processes for the selected guest package in this lease.', {
    lease_id: leaseIdSchema,
  }, ({ lease_id }) => execSync(lease_id, 'stop', {}, 15_000, 15_000));

  tool('send_broadcast', 'Send a scoped Intent broadcast to receivers inside the active guest package.', {
    lease_id: leaseIdSchema,
    action: z.string().min(1).max(256).optional(),
    component: z.string().min(1).max(256).optional(),
    data_uri: z.string().min(1).max(2048).optional(),
    extras: z.record(z.string(), z.union([z.string(), z.boolean(), z.number()])).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'send_broadcast', args, 15_000, 15_000));

  tool('reset_state', 'Reset the lease test user to a fresh install or restore a saved snapshot.', {
    lease_id: leaseIdSchema,
    mode: z.enum(['fresh', 'snapshot']),
    snapshot_id: id.optional(),
    snapshot_name: z.string().regex(/^[A-Za-z0-9_.-]{1,64}$/).optional(),
    allow_version_mismatch: z.boolean().optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'reset_state', args, 45_000, 45_000));

  tool('create_snapshot', 'Snapshot the current lease guest data (ephemeral or persistent named snapshot).', {
    lease_id: leaseIdSchema,
    name: z.string().regex(/^[A-Za-z0-9_.-]{1,64}$/).optional(),
    persistent: z.boolean().optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'create_snapshot', args, 45_000, 45_000));

  tool('list_snapshots', 'List available snapshots for the current or specified package.', {
    lease_id: leaseIdSchema,
    package_name: id.optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'list_snapshots', args, 15_000, 15_000));

  tool('delete_snapshot', 'Delete a snapshot by snapshot_id.', {
    lease_id: leaseIdSchema,
    snapshot_id: id,
  }, ({ lease_id, ...args }) => execSync(lease_id, 'delete_snapshot', args, 15_000, 15_000));

  tool('configure_plugins', 'Configure built-in mock_location, permissions, network capture/stub rules, and biometric stubs.', {
    lease_id: leaseIdSchema,
    mock_location: z.object({
      latitude: z.number().min(-90).max(90),
      longitude: z.number().min(-180).max(180),
      accuracy: z.number().min(0).max(100_000).optional(),
    }).optional(),
    permissions: z.object({
      mode: z.enum(['auto_grant', 'auto_deny', 'custom']),
      grant: z.array(z.string().min(1).max(128)).max(64).optional(),
      deny: z.array(z.string().min(1).max(128)).max(64).optional(),
    }).optional(),
    network: z.object({
      capture: z.boolean().optional(),
      offline: z.boolean().optional(),
      rules: z.array(z.record(z.string(), z.unknown())).max(32).optional(),
    }).optional(),
    biometric: z.object({
      mode: z.enum(['succeed', 'fail', 'cancel', 'none']),
      error_code: z.number().int().min(-1000).max(1000).optional(),
      error_message: z.string().max(200).optional(),
    }).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'configure_plugins', args, 20_000, 20_000));

  tool('inspect_guest', 'Inspect selected guest package, native ABIs, splits, live processes, and window status.', {
    lease_id: leaseIdSchema,
  }, ({ lease_id }) => execSync(lease_id, 'inspect_guest', {}, 15_000, 15_000));

  tool('get_logs', 'Read broker lifecycle events, guest logcat ring buffer, and latest ANR info.', {
    lease_id: leaseIdSchema,
    after_cursor: z.number().int().min(0).optional(),
    limit: z.number().int().min(1).max(200).default(50),
    min_level: z.enum(['V', 'D', 'I', 'W', 'E']).optional(),
    tag_filter: z.string().max(128).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'get_logs', args, 15_000, 15_000));

  tool('get_failure_bundle', 'Read the latest captured crash/ANR/exit failure bundle for the current guest.', {
    lease_id: leaseIdSchema,
  }, ({ lease_id }) => execSync(lease_id, 'get_failure_bundle', {}, 10_000, 10_000));

  tool('get_notifications', 'List virtual guest notifications.', {
    lease_id: leaseIdSchema,
    active_only: z.boolean().optional(),
    clear: z.boolean().optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'get_notifications', args, 10_000, 10_000));

  tool('get_network_logs', 'Read captured or stubbed HTTP requests from the guest network plugin.', {
    lease_id: leaseIdSchema,
    after_id: z.number().int().min(0).optional(),
    limit: z.number().int().min(1).max(200).default(50),
    clear: z.boolean().optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'get_network_logs', args, 15_000, 15_000));

  tool('get_guest_launch_trace', 'Read startup milestones from app bind through first pre-draw and window focus.', {
    lease_id: leaseIdSchema,
  }, ({ lease_id }) => execSync(lease_id, 'get_guest_launch_trace', {}, 15_000, 15_000));

  tool('sample_guest_threads', 'Sample Java thread stack traces in a running guest process.', {
    lease_id: leaseIdSchema,
    process_name: z.string().regex(/^[A-Za-z0-9_.:-]{1,200}$/).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'sample_guest_threads', args, 15_000, 15_000));

  tool('get_guest_meminfo', 'Read memory usage (PSS/RSS) for guest processes.', {
    lease_id: leaseIdSchema,
    package_name: id.optional(),
    pid: z.number().int().min(1).optional(),
    include_host: z.boolean().optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'get_guest_meminfo', args, 15_000, 15_000));

  tool('list_guest_files', 'List files in a guest virtual storage scope (obb, external_files, files, shared_prefs, databases).', {
    lease_id: leaseIdSchema,
    scope: z.enum(['obb', 'external_files', 'files', 'shared_prefs', 'databases']),
    path: z.string().max(512).optional(),
    offset: z.number().int().min(0).max(4096).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'list_guest_files', args, 15_000, 15_000));

  tool('read_guest_file', 'Read bytes (base64) from a guest virtual file.', {
    lease_id: leaseIdSchema,
    scope: z.enum(['obb', 'external_files', 'files', 'shared_prefs', 'databases']),
    path: z.string().min(1).max(512),
    offset: z.number().int().min(0).optional(),
    length: z.number().int().min(1).max(32768).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'read_guest_file', args, 15_000, 15_000));

  tool('write_guest_file', 'Write or append base64 bytes to a file inside a temporary test guest.', {
    lease_id: leaseIdSchema,
    scope: z.enum(['obb', 'external_files', 'files', 'shared_prefs', 'databases']),
    path: z.string().min(1).max(512),
    data_base64: z.string().min(4),
    append: z.boolean().optional(),
    create_parents: z.boolean().optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'write_guest_file', args, 15_000, 15_000));

  tool('delete_guest_file', 'Delete a file inside a temporary test guest.', {
    lease_id: leaseIdSchema,
    scope: z.enum(['obb', 'external_files', 'files', 'shared_prefs', 'databases']),
    path: z.string().min(1).max(512),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'delete_guest_file', args, 15_000, 15_000));

  tool('list_guest_proc', 'List guest PIDs or /proc/<pid> entries (fd, fdinfo, task).', {
    lease_id: leaseIdSchema,
    pid: z.number().int().min(1).optional(),
    path: z.string().max(256).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'list_guest_proc', args, 15_000, 15_000));

  tool('read_guest_proc', 'Read an allowlisted /proc/<pid> diagnostic file (maps, smaps, status, cmdline, task/*/status).', {
    lease_id: leaseIdSchema,
    pid: z.number().int().min(1).optional(),
    path: z.string().min(1).max(256),
    offset: z.number().int().min(0).optional(),
    length: z.number().int().min(1).max(32768).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'read_guest_proc', args, 15_000, 15_000));

  tool('gms_status', 'Check virtual GMS/Play Store/GSF installation and embedded Google account bridge status.', {
    lease_id: leaseIdSchema,
    user_id: z.number().int().min(0).max(19999).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'gms_status', args, 15_000, 15_000));

  tool('install_gms_apk', 'Install a staged GMS/Vending/GSF APK into a virtual user.', {
    lease_id: leaseIdSchema,
    artifact_id: id,
    user_id: z.number().int().min(0).max(19999).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'install_gms_apk', args, 120_000, 60_000));

  tool('uninstall_gms', 'Uninstall virtual GMS packages from a virtual user.', {
    lease_id: leaseIdSchema,
    user_id: z.number().int().min(0).max(19999).optional(),
    package_name: z.enum(['com.google.android.gms', 'com.android.vending', 'com.google.android.gsf']).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'uninstall_gms', args, 30_000, 30_000));

  tool('inspect_guest_ui', 'Inspect live Android View hierarchy of the running guest (resource IDs, classes, text, colors, sizes, listeners, WebViews).', {
    lease_id: leaseIdSchema,
    include_invisible: z.boolean().default(false),
    text_contains: z.string().max(256).optional(),
    id_contains: z.string().max(256).optional(),
    class_contains: z.string().max(256).optional(),
    max_nodes: z.number().int().min(1).max(800).default(250),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'inspect_guest_ui', args, 15_000, 15_000));

  tool('inspect_guest_classes', 'Search classes in the guest APK ClassLoader or reflect methods, fields, and static values of a specific class.', {
    lease_id: leaseIdSchema,
    class_name: z.string().max(256).optional(),
    query: z.string().max(256).optional(),
    limit: z.number().int().min(1).max(300).default(100),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'inspect_guest_classes', args, 15_000, 15_000));

  tool('inspect_guest_libs', 'List loaded native .so libraries in the guest process or query symbols of a library.', {
    lease_id: leaseIdSchema,
    filter: z.string().max(160).optional(),
    library: z.string().max(160).optional(),
    symbol_filter: z.string().max(160).optional(),
    limit: z.number().int().min(1).max(300).default(100),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'inspect_guest_libs', args, 15_000, 15_000));

  tool('inspect_guest_prefs', 'List SharedPreferences files of the guest APK and optionally read all key/value entries of one file.', {
    lease_id: leaseIdSchema,
    prefs_name: z.string().max(160).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'inspect_guest_prefs', args, 15_000, 15_000));

  tool('list_scripts', 'List installed runtime customization scripts and live status.', {
    lease_id: leaseIdSchema,
    package_name: z.string().max(160).optional(),
    user_id: z.number().int().min(0).max(19999).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'list_scripts', args, 15_000, 15_000));

  tool('get_script', 'Fetch full definition and live process status for a runtime script.', {
    lease_id: leaseIdSchema,
    id: id,
  }, ({ lease_id, id: scriptId }) => execSync(lease_id, 'get_script', { id: scriptId }, 15_000, 15_000));

  tool('upsert_script', 'Create or update a runtime UI/behavior customization script and live-reload running guest processes.', {
    lease_id: leaseIdSchema,
    id: id,
    name: z.string().min(1).max(100).optional(),
    description: z.string().max(500).optional(),
    author: z.string().max(64).optional(),
    version: z.string().max(32).optional(),
    package_name: z.string().max(160).default('*'),
    enabled: z.boolean().default(true),
    tags: z.array(z.string().max(32)).max(12).optional(),
    settings_schema: z.array(z.record(z.string(), z.unknown())).max(32).optional(),
    settings: z.record(z.string(), z.unknown()).optional(),
    ui_rules: z.array(z.record(z.string(), z.unknown())).max(64).optional(),
    behavior_rules: z.array(z.record(z.string(), z.unknown())).max(64).optional(),
    script_js: z.string().max(65536).optional(),
    dex_entry_class: z.string().max(256).optional(),
    dex_base64: z.string().max(262144).optional(),
    dex_artifact_id: id.optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'upsert_script', args, 20_000, 20_000));

  tool('set_script_enabled', 'Enable or disable a runtime script and live-reload running guest processes.', {
    lease_id: leaseIdSchema,
    id: id,
    enabled: z.boolean(),
  }, ({ lease_id, id: scriptId, enabled }) =>
    execSync(lease_id, 'set_script_enabled', { id: scriptId, enabled }, 15_000, 15_000));

  tool('update_script_settings', 'Update typed settings values of a script and live-reload guest processes.', {
    lease_id: leaseIdSchema,
    id: id,
    settings: z.record(z.string(), z.unknown()),
  }, ({ lease_id, id: scriptId, settings }) =>
    execSync(lease_id, 'update_script_settings', { id: scriptId, settings }, 15_000, 15_000));

  tool('export_script', 'Export a script as a portable .bbscript.json bundle.', {
    lease_id: leaseIdSchema,
    id: id,
  }, ({ lease_id, id: scriptId }) => execSync(lease_id, 'export_script', { id: scriptId }, 15_000, 15_000));

  tool('import_script', 'Import a .bbscript.json bundle and live-reload guest processes.', {
    lease_id: leaseIdSchema,
    bundle: z.record(z.string(), z.unknown()),
  }, ({ lease_id, bundle }) => execSync(lease_id, 'import_script', bundle, 20_000, 20_000));

  tool('delete_script', 'Delete a runtime script (or all scripts) and revert live UI overrides.', {
    lease_id: leaseIdSchema,
    id: id.optional(),
    all: z.boolean().optional(),
  }, ({ lease_id, id: scriptId, all }) =>
    execSync(lease_id, 'delete_script', all ? { all: true } : { id: scriptId }, 15_000, 15_000));

  tool('get_script_status', 'Read hit counts, recent events, native hook stats, and restart_required status for scripts.', {
    lease_id: leaseIdSchema,
    package_name: z.string().max(160).optional(),
    user_id: z.number().int().min(0).max(19999).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'get_script_status', args, 15_000, 15_000));

  tool('reload_scripts', 'Force live reload of scripts in running guest processes.', {
    lease_id: leaseIdSchema,
    package_name: z.string().max(160).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'reload_scripts', args, 15_000, 15_000));

  tool('list_hooks', 'List low-level dynamic hook rules and installed DEX modules.', {
    lease_id: leaseIdSchema,
    package_name: z.string().max(160).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'list_hooks', args, 15_000, 15_000));

  tool('get_hook_status', 'Read live status for low-level dynamic hook rules.', {
    lease_id: leaseIdSchema,
  }, ({ lease_id }) => execSync(lease_id, 'get_hook_status', {}, 15_000, 15_000));

  tool('upsert_hook_rule', 'Create or update a low-level hook rule (bound_binder, service_method, build_field, uncaught_exception_guard).', {
    lease_id: leaseIdSchema,
    id: id,
    enabled: z.boolean().optional(),
    package_name: z.string().max(160).optional(),
    type: z.enum(['bound_binder', 'service_method', 'build_field', 'uncaught_exception_guard']),
    config: z.record(z.string(), z.unknown()),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'upsert_hook_rule', args, 15_000, 15_000));

  tool('delete_hook_rule', 'Delete one or all low-level hook rules.', {
    lease_id: leaseIdSchema,
    id: id.optional(),
    all: z.boolean().optional(),
  }, ({ lease_id, id: ruleId, all }) =>
    execSync(lease_id, 'delete_hook_rule', all ? { all: true } : { id: ruleId }, 15_000, 15_000));

  tool('install_hook_dex', 'Install a custom DEX hook module (via dex_artifact_id or inline dex_base64).', {
    lease_id: leaseIdSchema,
    id: id,
    entry_class: z.string().min(1).max(256),
    package_name: z.string().max(160).optional(),
    enabled: z.boolean().optional(),
    config: z.record(z.string(), z.unknown()).optional(),
    dex_base64: z.string().max(262144).optional(),
    dex_artifact_id: id.optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'install_hook_dex', args, 20_000, 20_000));

  tool('delete_hook_dex', 'Delete one or all custom DEX hook modules.', {
    lease_id: leaseIdSchema,
    id: id.optional(),
    all: z.boolean().optional(),
  }, ({ lease_id, id: dexId, all }) =>
    execSync(lease_id, 'delete_hook_dex', all ? { all: true } : { id: dexId }, 15_000, 15_000));

  tool('clear_hooks', 'Clear all low-level hook rules and DEX modules.', {
    lease_id: leaseIdSchema,
  }, ({ lease_id }) => execSync(lease_id, 'clear_hooks', {}, 15_000, 15_000));

  tool('inspect_guest_instances', 'Frida Java.choose equivalent: enumerate live heap instances of a class, read fields, or mutate/invoke methods.', {
    lease_id: leaseIdSchema,
    class_name: z.string().min(1).max(256),
    include_subclasses: z.boolean().default(true),
    max_instances: z.number().int().min(1).max(50).default(20),
    set_field: z.string().max(128).optional(),
    set_value: z.unknown().optional(),
    invoke_method: z.string().max(128).optional(),
    instance_index: z.number().int().min(-1).max(50).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'inspect_guest_instances', args, 15_000, 15_000));

  tool('invoke_guest_method', 'Invoke a static method or read/write a static field on any guest class.', {
    lease_id: leaseIdSchema,
    class_name: z.string().min(1).max(256),
    method_name: z.string().max(128).optional(),
    args: z.array(z.unknown()).max(16).optional(),
    field_name: z.string().max(128).optional(),
    set_value: z.unknown().optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'invoke_guest_method', args, 15_000, 15_000));

  tool('inspect_guest_databases', 'List guest SQLite databases, inspect table schemas, and run read-only SELECT queries.', {
    lease_id: leaseIdSchema,
    db_name: z.string().max(160).optional(),
    sql: z.string().max(2048).optional(),
    limit: z.number().int().min(1).max(200).default(50),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'inspect_guest_databases', args, 15_000, 15_000));

  tool('memory_maps', 'List /proc/self/maps memory regions inside the guest process.', {
    lease_id: leaseIdSchema,
    filter: z.string().max(160).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'memory_maps', args, 15_000, 15_000));

  tool('memory_scan', 'Scan or refine guest memory for AOB hex patterns (with ?? wildcards), UTF-8 strings, or i32/i64/f32/f64 values.', {
    lease_id: leaseIdSchema,
    filter: z.string().max(160).optional(),
    query: z.string().min(1).max(512),
    mode: z.enum(['aob', 'utf8', 'i32', 'i64', 'f32', 'f64']).default('aob'),
    previous_addresses: z.array(z.string()).max(250).optional(),
    limit: z.number().int().min(1).max(250).default(100),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'memory_scan', args, 20_000, 20_000));

  tool('memory_read_bytes', 'Read raw bytes (hex + ASCII) from a readable guest memory address.', {
    lease_id: leaseIdSchema,
    address: z.string().min(1).max(32),
    size: z.number().int().min(1).max(4096).default(64),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'memory_read_bytes', args, 15_000, 15_000));

  tool('memory_write_bytes', 'Write hex bytes to guest memory (with optional Dobby CodePatch for executable pages).', {
    lease_id: leaseIdSchema,
    address: z.string().min(1).max(32),
    hex: z.string().min(2).max(2048),
    code_patch: z.boolean().default(false),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'memory_write_bytes', args, 15_000, 15_000));

  tool('memory_pointer_chain', 'Resolve a multi-level pointer chain ([library+off0] -> +off1 -> ...) and read preview bytes/scalars.', {
    lease_id: leaseIdSchema,
    library: z.string().max(160).optional(),
    offsets: z.array(z.union([z.number(), z.string()])).min(1).max(16),
    size: z.number().int().min(0).max(4096).default(8),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'memory_pointer_chain', args, 15_000, 15_000));

  tool('memory_freeze', 'Freeze, unfreeze, or list live Cheat-Engine style continuous value freezes on addresses or pointer chains.', {
    lease_id: leaseIdSchema,
    action: z.enum(['set', 'remove', 'unfreeze', 'list', 'clear']).default('set'),
    id: id.optional(),
    library: z.string().max(160).optional(),
    address: z.string().max(32).optional(),
    offsets: z.array(z.union([z.number(), z.string()])).max(16).optional(),
    value_type: z.enum(['i32', 'i64', 'f32', 'f64', 'hex']).default('i32'),
    value: z.union([z.number(), z.string(), z.boolean()]).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'memory_freeze', args, 15_000, 15_000));

  tool('native_patch', 'Apply or revert a revertable CodePatch at a library+offset in the guest process.', {
    lease_id: leaseIdSchema,
    id: id.default('adhoc-patch'),
    library: z.string().max(160).optional(),
    offset: z.union([z.number(), z.string()]).optional(),
    hex: z.string().max(512).optional(),
    revert: z.boolean().optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'native_patch', args, 15_000, 15_000));

  tool('trace_start', 'Start frida-trace style live call tracing across native symbols, Android services, and SSL.', {
    lease_id: leaseIdSchema,
    library: z.string().max(160).optional(),
    symbol_filter: z.string().max(160).optional(),
    max_hooks: z.number().int().min(1).max(24).default(12),
    backtrace: z.boolean().default(true),
    services: z.array(z.string().max(128)).max(16).optional(),
    ssl_tap: z.boolean().default(false),
    ssl_unpin: z.boolean().default(false),
    clear: z.boolean().default(true),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'trace_start', args, 15_000, 15_000));

  tool('trace_read', 'Read collected live trace events (Java/service, native hooks/probes with backtraces, and SSL plaintext).', {
    lease_id: leaseIdSchema,
    limit: z.number().int().min(1).max(200).default(100),
    clear: z.boolean().default(false),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'trace_read', args, 15_000, 15_000));

  tool('trace_stop', 'Stop active call tracing and return captured trace events.', {
    lease_id: leaseIdSchema,
  }, ({ lease_id }) => execSync(lease_id, 'trace_stop', {}, 15_000, 15_000));

  tool('get_native_trace', 'Read native hook/probe register & backtrace events.', {
    lease_id: leaseIdSchema,
    limit: z.number().int().min(1).max(200).default(50),
    clear: z.boolean().default(false),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'get_native_trace', args, 15_000, 15_000));

  tool('get_ssl_logs', 'Read captured plaintext SSL_read/SSL_write traffic from native SSL hooks.', {
    lease_id: leaseIdSchema,
    limit: z.number().int().min(1).max(200).default(50),
    clear: z.boolean().default(false),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'get_ssl_logs', args, 15_000, 15_000));

  tool('eval_script', 'Agent REPL: execute imperative script_js inside the live guest process to inspect or test hooks.', {
    lease_id: leaseIdSchema,
    script_js: z.string().min(1).max(65536),
    settings: z.record(z.string(), z.unknown()).optional(),
    allow_hooks: z.boolean().default(true),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'eval_script', args, 15_000, 15_000));

  tool('traffic_configure', 'Configure in-guest decrypted traffic capture: native SSL_read/SSL_write tapping, Java HTTP/OkHttp + DNS hooks, TLS 1.2/1.3 NSS keylog capture, X.509 cert extraction, SSL unpinning, and app-specific extra native SSL libraries.', {
    lease_id: leaseIdSchema,
    ssl_tap: z.boolean().optional(),
    ssl_unpin: z.boolean().optional(),
    keylog: z.boolean().optional(),
    certs: z.boolean().optional(),
    capture_http: z.boolean().optional(),
    capture_dns: z.boolean().optional(),
    libraries: z.array(z.string().min(1).max(128)).max(16).optional(),
    clear: z.boolean().default(false),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'traffic_configure', args, 15_000, 15_000));

  tool('traffic_read', 'Read unified decrypted traffic (native SSL + Java HTTP/DNS + script-emitted custom protocol frames), NSS keylog lines/text (for tshark decryption), custom cipher keys, X.509 certificates, and optional /proc/net socket inventory.', {
    lease_id: leaseIdSchema,
    limit: z.number().int().min(1).max(512).default(100),
    clear: z.boolean().default(false),
    include_keylog: z.boolean().default(true),
    include_certs: z.boolean().default(true),
    include_sockets: z.boolean().default(false),
    protocol: z.string().max(64).optional(),
    peer: z.string().max(128).optional(),
    host: z.string().max(256).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'traffic_read', args, 15_000, 15_000));

  tool('traffic_clear', 'Clear collected decrypted traffic, keylog lines, custom cipher keys, and certificates in the guest.', {
    lease_id: leaseIdSchema,
  }, ({ lease_id }) => execSync(lease_id, 'traffic_clear', {}, 15_000, 15_000));

  tool('traffic_export_har', 'Export captured traffic from either a live guest or a recorded Run Bundle (run_id) as standard HAR v1.2 JSON.', {
    lease_id: leaseIdSchema,
    run_id: id.optional(),
    package_name: z.string().min(1).max(160).optional(),
    user_id: z.number().int().min(0).max(19999).optional(),
    protocol: z.string().max(64).optional(),
    peer: z.string().max(128).optional(),
    host: z.string().max(256).optional(),
    save_file: z.boolean().default(true),
    inline: z.boolean().default(false),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'traffic_export_har', args, 30_000, 30_000));

  tool('runs_probes', 'List available Surgical Run Recorder probes (sfi_audit, logcat, crash_exit, hooks_env, network_traffic, script_events) and any saved per-app preset.', {
    lease_id: leaseIdSchema,
    package_name: z.string().min(1).max(160).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'runs_probes', args, 10_000, 10_000));

  tool('runs_start', 'Arm a per-app Surgical Run Session with selected probes and optionally launch the guest app. Artifacts auto-save on normal exit or crash.', {
    lease_id: leaseIdSchema,
    package_name: z.string().min(1).max(160).optional(),
    user_id: z.number().int().min(0).max(19999).optional(),
    probes: z.array(z.string().min(1).max(64)).max(32).optional(),
    probe_config: z.record(z.string(), z.unknown()).optional(),
    label: z.string().max(200).optional(),
    launch: z.boolean().default(true),
    stop_existing: z.boolean().default(true),
    save_preset: z.boolean().default(true),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'runs_start', args, 30_000, 30_000));

  tool('runs_status', 'Check currently recording Surgical Run Sessions (or check whether a specific run_id has finalized).', {
    lease_id: leaseIdSchema,
    run_id: id.optional(),
    package_name: z.string().min(1).max(160).optional(),
    user_id: z.number().int().min(0).max(19999).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'runs_status', args, 10_000, 10_000));

  tool('runs_stop', 'Stop an active Surgical Run Session, finalize and save all selected probe artifacts, and optionally stop the guest app.', {
    lease_id: leaseIdSchema,
    run_id: id.optional(),
    package_name: z.string().min(1).max(160).optional(),
    user_id: z.number().int().min(0).max(19999).optional(),
    stop_app: z.boolean().default(false),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'runs_stop', args, 20_000, 20_000));

  tool('runs_list', 'List recorded Surgical Run Bundles (newest first) with status, duration, exit reason, enabled probes, and byte sizes.', {
    lease_id: leaseIdSchema,
    package_name: z.string().min(1).max(160).optional(),
    limit: z.number().int().min(1).max(500).default(50),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'runs_list', args, 15_000, 15_000));

  tool('runs_get', 'Read full manifest, artifact inventory, exit diagnostics, SFI summary, and active hooks snapshot for a recorded run.', {
    lease_id: leaseIdSchema,
    run_id: id,
    package_name: z.string().min(1).max(160).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'runs_get', args, 15_000, 15_000));

  tool('runs_query', 'Filter and query any stream inside a recorded Run Bundle (e.g. last 5000ms of sfi or logcat before crash) without pulling huge raw files.', {
    lease_id: leaseIdSchema,
    run_id: id,
    package_name: z.string().min(1).max(160).optional(),
    stream: z.string().min(1).max(64).default('timeline'),
    category: z.string().max(128).optional(),
    layer: z.string().max(128).optional(),
    severity: z.string().max(32).optional(),
    contains: z.string().max(256).optional(),
    last_ms: z.number().int().min(0).max(86_400_000).optional(),
    offset: z.number().int().min(0).max(10_000_000).optional(),
    limit: z.number().int().min(1).max(1000).default(200),
    tail: z.boolean().optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'runs_query', args, 20_000, 20_000));

  tool('runs_traffic', 'Query captured network/TLS/HTTP/DNS traffic, sockets, X.509 certs, and NSS keylog inside a recorded Run Bundle.', {
    lease_id: leaseIdSchema,
    run_id: id,
    package_name: z.string().min(1).max(160).optional(),
    protocol: z.string().max(64).optional(),
    dir: z.string().max(32).optional(),
    host: z.string().max(256).optional(),
    peer: z.string().max(128).optional(),
    method: z.string().max(16).optional(),
    search: z.string().max(256).optional(),
    offset: z.number().int().min(0).max(10_000_000).optional(),
    limit: z.number().int().min(1).max(500).default(150),
    include_aux: z.boolean().default(true),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'runs_traffic', args, 20_000, 20_000));

  tool('runs_timeline', 'Build a synchronized CLOCK_MONOTONIC cross-layer timeline merging core lifecycle, SFI syscalls, plugin/script events, network traffic, and high-signal logcat lines.', {
    lease_id: leaseIdSchema,
    run_id: id,
    package_name: z.string().min(1).max(160).optional(),
    layers: z.string().max(128).optional(),
    severity: z.string().max(32).optional(),
    contains: z.string().max(256).optional(),
    include_logcat: z.boolean().default(true),
    last_ms: z.number().int().min(0).max(86_400_000).optional(),
    offset: z.number().int().min(0).max(10_000_000).optional(),
    limit: z.number().int().min(1).max(1000).default(250),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'runs_timeline', args, 20_000, 20_000));

  tool('runs_maps', 'Parse /proc/<pid>/maps into aggregated ELF/.so, DEX/OAT, stack, heap, and RWX modules, optionally diffing against a baseline compare_run_id.', {
    lease_id: leaseIdSchema,
    run_id: id,
    package_name: z.string().min(1).max(160).optional(),
    compare_run_id: id.optional(),
    compare_package_name: z.string().min(1).max(160).optional(),
    kind: z.string().max(32).optional(),
    filter: z.string().max(256).optional(),
    sort: z.enum(['size', 'addr', 'rwx']).default('size'),
    include_regions: z.boolean().default(false),
    limit: z.number().int().min(1).max(1000).default(300),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'runs_maps', args, 20_000, 20_000));

  tool('runs_export_html', 'Generate a self-contained offline HTML Surgical Workbench report (Timeline, SFI, Maps, Network, Hooks) for a recorded Run Bundle.', {
    lease_id: leaseIdSchema,
    run_id: id,
    package_name: z.string().min(1).max(160).optional(),
    save_file: z.boolean().default(true),
    inline: z.boolean().default(false),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'runs_export_html', args, 30_000, 30_000));

  tool('runs_export_zip', 'Package a recorded Run Bundle into a ZIP file for easy download/sharing.', {
    lease_id: leaseIdSchema,
    run_id: id,
    package_name: z.string().min(1).max(160).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'runs_export_zip', args, 30_000, 30_000));

  tool('runs_delete', 'Delete a specific run, prune old runs keeping the latest N, delete runs older than D days, or delete all finalized runs.', {
    lease_id: leaseIdSchema,
    run_id: id.optional(),
    package_name: z.string().min(1).max(160).optional(),
    all: z.boolean().optional(),
    force: z.boolean().optional(),
    keep_latest: z.number().int().min(0).max(500).optional(),
    older_than_days: z.number().int().min(0).max(3650).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'runs_delete', args, 25_000, 25_000));

  tool('hooks_inspect', 'Inspect all active built-in Java service proxies (with live hit counts), native layers (Seccomp, Linker, PLT symbols, ProxyStealthHook), dynamic hook rules, and installed plugins.', {
    lease_id: leaseIdSchema,
    package_name: z.string().min(1).max(160).optional(),
    user_id: z.number().int().min(0).max(19999).optional(),
    layer: z.enum(['all', 'java', 'native']).optional(),
    filter: z.string().max(128).optional(),
    include_methods: z.boolean().default(false),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'hooks_inspect', args, 15_000, 15_000));

  tool('hooks_set_builtin', 'Enable or disable a built-in BlackBox hook (Java proxy or ProxyStealthHook) per package to isolate crashes or detection triggers.', {
    lease_id: leaseIdSchema,
    package_name: z.string().min(1).max(160).default('*'),
    user_id: z.number().int().min(0).max(19999).optional(),
    hook_id: id,
    enabled: z.boolean(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'hooks_set_builtin', args, 15_000, 15_000));

  tool('plugins_install', 'Hot-install or update a Plugin Base v1 bundle (zip_base64 with plugin.json + classes.dex/script.js, or JSON bundle) without rebuilding the APK.', {
    lease_id: leaseIdSchema,
    zip_base64: z.string().max(4 * 1024 * 1024).optional(),
    bundle: z.record(z.string(), z.unknown()).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'plugins_install', args, 25_000, 25_000));

  tool('plugins_install_preset', 'Install a built-in Plugin Base v1 preset (such as network_inspector) for an app or globally with customizable initial settings.', {
    lease_id: leaseIdSchema,
    preset_id: id.default('network_inspector'),
    package_name: z.string().min(1).max(160).default('*'),
    enabled: z.boolean().default(true),
    ssl_tap: z.boolean().optional(),
    ssl_unpin: z.boolean().optional(),
    capture_http: z.boolean().optional(),
    capture_dns: z.boolean().optional(),
    libraries: z.string().max(256).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'plugins_install_preset', args, 20_000, 20_000));

  tool('plugins_actions', 'List all callable plugin panel actions and live metrics exposed inside the running guest app.', {
    lease_id: leaseIdSchema,
    plugin_id: id.optional(),
    package_name: z.string().min(1).max(160).optional(),
    user_id: z.number().int().min(0).max(19999).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'plugins_actions', args, 10_000, 10_000));

  tool('plugins_invoke', 'Headlessly invoke a plugin floating-panel action (with exact UI parity) inside the running guest app and return structured result + metrics.', {
    lease_id: leaseIdSchema,
    plugin_id: id,
    action_id: id,
    params: z.record(z.string(), z.unknown()).optional(),
    package_name: z.string().min(1).max(160).optional(),
    user_id: z.number().int().min(0).max(19999).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'plugins_invoke', args, 20_000, 20_000));

  tool('plugins_export_zip', 'Export an installed plugin/script (manifest + optional classes.dex) as a .zip bundle.', {
    lease_id: leaseIdSchema,
    id,
    include_base64: z.boolean().default(false),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'plugins_export_zip', args, 15_000, 15_000));

  tool('runs_preset_get', 'Get the saved default Launch & Record probe preset for a package.', {
    lease_id: leaseIdSchema,
    package_name: z.string().min(1).max(160),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'runs_preset_get', args, 10_000, 10_000));

  tool('runs_preset_set', 'Save the default Launch & Record probe preset for a package.', {
    lease_id: leaseIdSchema,
    package_name: z.string().min(1).max(160),
    probes: z.array(z.string().min(1).max(64)).max(32),
    probe_config: z.record(z.string(), z.unknown()).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'runs_preset_set', args, 10_000, 10_000));

  tool('memory_list', 'List mapped memory regions of the attached guest process.', {
    lease_id: leaseIdSchema,
    filter: z.string().max(128).optional(),
    max_regions: z.number().int().min(1).max(2000).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'memory_list', args, 15_000, 15_000));

  tool('memory_dump', 'Dump a memory region of the attached guest process to a file or hex preview.', {
    lease_id: leaseIdSchema,
    address: z.union([z.number(), z.string()]),
    size: z.number().int().min(1).max(16 * 1024 * 1024),
    output_path: z.string().max(260).optional(),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'memory_dump', args, 20_000, 20_000));

  tool('memory_read', 'Read raw bytes (hex) from a guest process virtual address.', {
    lease_id: leaseIdSchema,
    address: z.union([z.number(), z.string()]),
    size: z.number().int().min(1).max(4096).default(64),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'memory_read', args, 10_000, 10_000));

  tool('memory_write', 'Write hex bytes to a guest process virtual address (optionally via DobbyCodePatch).', {
    lease_id: leaseIdSchema,
    address: z.union([z.number(), z.string()]),
    hex: z.string().min(2).max(4096),
    use_code_patch: z.boolean().default(false),
  }, ({ lease_id, ...args }) => execSync(lease_id, 'memory_write', args, 10_000, 10_000));

  res.on('close', () => { void server.close().catch(() => {}); });
  await server.connect(transport);
  await transport.handleRequest(req, res, body);
}
