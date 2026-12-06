export const subprotocol = 'newblackbox.test.v1';
export const frameLimit = 256 * 1024;
export const heartbeatSeconds = 15;
export const offlineMillis = 45_000;
export const apkLimit = 256 * 1024 * 1024;
export const screenshotLimit = 8 * 1024 * 1024;

export const errorCodes = {
  lease_lost: -32001, device_not_ready: -32002, no_active_window: -32002,
  headless_display_unavailable: -32002, headless_launch_failed: -32005, wrong_display: -32005,
  stale_window: -32003, stale_revision: -32003, guest_exited: -32004,
  guest_hung: -32004, unsupported: -32005, deadline_exceeded: -32006,
  outcome_unknown: -32006, artifact_rejected: -32007, operation_conflict: -32008,
  launch_dispatch_failed: -32005, launch_window_timeout: -32006, environment_rejected: -32005,
  invalid_test_hook: -32005, test_hook_target_changed: -32008,
  virtual_app_not_found: -32012, invalid_guest_file_request: -32013, guest_file_unavailable: -32014,
  reset_incomplete: -32009, memory_range_invalid: -32010, memory_region_not_found: -32011,
  element_not_found: -32015, snapshot_not_found: -32016, step_failed: -32017,
  run_not_found: -32018, run_active: -32008,
};

export class RequestError extends Error {
  constructor(status, reason, details) {
    super(details ? `${reason}: ${typeof details === 'string' ? details : JSON.stringify(details)}` : reason);
    this.status = status;
    this.reason = reason;
    if (details !== undefined) this.details = details;
  }
}

export function requireValid(condition, status = 400, reason = 'invalid_request', details) {
  if (!condition) throw new RequestError(status, reason, details);
}

export const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
export const isId = value => typeof value === 'string' && /^[a-zA-Z0-9_.-]{1,100}$/.test(value);
export const isNodeId = value => typeof value === 'string' && /^[a-zA-Z0-9_.#:-]{1,140}$/.test(value);
export const isHash = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
export const isInteger = (value, min, max) => Number.isInteger(value) && value >= min && value <= max;
const point = value => Array.isArray(value) && value.length === 2 &&
  value.every(coordinate => isInteger(coordinate, 0, 16384));
const normPoint = value => Array.isArray(value) && value.length === 2 &&
  value.every(coordinate => typeof coordinate === 'number' && Number.isFinite(coordinate) &&
    coordinate >= 0 && coordinate <= 1);
const noArgs = args => Object.keys(args).length === 0;
const maxRegionBytes = 16 * 1024;
const memoryRegion = args => (args.window_id === undefined || isId(args.window_id)) &&
  typeof args.region === 'string' && /^[a-zA-Z0-9_.-]{1,64}$/.test(args.region);
const offset = args => isInteger(args.offset, 0, maxRegionBytes - 1);
const only = (args, ...fields) => Object.keys(args).every(key => fields.includes(key));
const boundedStr = (value, max = 256) => typeof value === 'string' && value.length > 0 && value.length <= max;
const optionalWindowRevision = args =>
  (args.window_id === undefined || isId(args.window_id)) &&
  (args.revision === undefined || isInteger(args.revision, 0, Number.MAX_SAFE_INTEGER));

function validSelector(sel) {
  if (!isObject(sel)) return false;
  if (!only(sel, 'node_id', 'resource_id', 'text', 'text_contains', 'description',
    'description_contains', 'class_name', 'clickable', 'enabled', 'index')) return false;
  const hasCriteria = sel.node_id !== undefined || sel.resource_id !== undefined ||
    sel.text !== undefined || sel.text_contains !== undefined ||
    sel.description !== undefined || sel.description_contains !== undefined ||
    sel.class_name !== undefined || sel.clickable !== undefined || sel.enabled !== undefined;
  if (!hasCriteria) return false;
  return (sel.node_id === undefined || isNodeId(sel.node_id)) &&
    (sel.resource_id === undefined || (typeof sel.resource_id === 'string' && sel.resource_id.length <= 256)) &&
    (sel.text === undefined || (typeof sel.text === 'string' && sel.text.length <= 512)) &&
    (sel.text_contains === undefined || (typeof sel.text_contains === 'string' && sel.text_contains.length <= 512)) &&
    (sel.description === undefined || (typeof sel.description === 'string' && sel.description.length <= 512)) &&
    (sel.description_contains === undefined || (typeof sel.description_contains === 'string' && sel.description_contains.length <= 512)) &&
    (sel.class_name === undefined || (typeof sel.class_name === 'string' && sel.class_name.length <= 256)) &&
    (sel.clickable === undefined || typeof sel.clickable === 'boolean') &&
    (sel.enabled === undefined || typeof sel.enabled === 'boolean') &&
    (sel.index === undefined || isInteger(sel.index, 0, 1000));
}

function validTarget(args) {
  const hasNode = args.node_id !== undefined;
  const hasSel = args.selector !== undefined;
  const hasPx = args.x_px !== undefined || args.y_px !== undefined;
  const hasNorm = args.x_norm !== undefined || args.y_norm !== undefined;
  if (!hasNode && !hasSel && !hasPx && !hasNorm) return false;
  if (hasNode && !isNodeId(args.node_id)) return false;
  if (hasSel && !validSelector(args.selector)) return false;
  if (hasPx && !point([args.x_px, args.y_px])) return false;
  if (hasNorm && !normPoint([args.x_norm, args.y_norm])) return false;
  return true;
}

function validOptionalTargetNodeOrSelector(args) {
  if (args.node_id !== undefined && !isNodeId(args.node_id)) return false;
  if (args.selector !== undefined && !validSelector(args.selector)) return false;
  return true;
}

function validMemoryWrite(args) {
  const value = args.data_base64;
  if (!only(args, 'window_id', 'region', 'offset', 'data_base64') ||
      !memoryRegion(args) || !offset(args) || typeof value !== 'string' || value.length < 4 ||
      value.length > 4 * Math.ceil(maxRegionBytes / 3)) return false;
  const decoded = Buffer.from(value, 'base64');
  return decoded.length > 0 && decoded.length <= maxRegionBytes - args.offset &&
    decoded.toString('base64') === value;
}

const guestFileScope = args => ['obb', 'external_files', 'files', 'shared_prefs', 'databases'].includes(args.scope);

const maxProcFileBytes = 2 * 1024 * 1024;
const maxProcReadBytes = 32 * 1024;
const allowedProcFiles = new Set([
  'status', 'stat', 'statm', 'smaps_rollup', 'smaps', 'maps', 'cmdline', 'comm',
  'oom_score', 'oom_score_adj', 'oom_adj', 'limits', 'io', 'sched', 'schedstat',
  'wchan', 'cgroup', 'mountinfo',
]);
const allowedProcTaskFiles = new Set([
  'status', 'stat', 'statm', 'comm', 'sched', 'schedstat', 'wchan', 'io',
]);
const isNumericProcId = value => typeof value === 'string' && /^[0-9]{1,10}$/.test(value);

function hasSafeProcSegments(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 256) return false;
  if (value.startsWith('/') || value.endsWith('/') || value.includes('//') ||
      value.includes('\\') || /[\x00-\x1f\x7f]/.test(value)) {
    return false;
  }
  return value.split('/').every(part => part.length > 0 && part !== '.' && part !== '..');
}

function validProcListPath(value) {
  if (value === '') return true;
  if (!hasSafeProcSegments(value)) return false;
  const parts = value.split('/');
  if (parts.length === 1) return ['fd', 'fdinfo', 'task'].includes(parts[0]);
  if (parts.length === 2) return parts[0] === 'task' && isNumericProcId(parts[1]);
  return false;
}

function validProcReadPath(value) {
  if (!hasSafeProcSegments(value)) return false;
  const parts = value.split('/');
  if (parts.length === 1) return allowedProcFiles.has(parts[0]);
  if (parts.length === 2) return parts[0] === 'fdinfo' && isNumericProcId(parts[1]);
  if (parts.length === 3) {
    return parts[0] === 'task' && isNumericProcId(parts[1]) && allowedProcTaskFiles.has(parts[2]);
  }
  return false;
}

function relativeGuestPath(value) {
  if (typeof value !== 'string' || value.length > 512) return false;
  const segments = value.split('/');
  return segments.length <= 32 && segments.every(segment => segment.length >= 1 && segment.length <= 128 &&
    segment !== '.' && segment !== '..' && !/[\\\x00-\x1f\x7f]/.test(segment));
}

function validGuestWrite(args) {
  if (!only(args, 'scope', 'path', 'data_base64', 'append', 'create_parents') ||
      !guestFileScope(args) || !relativeGuestPath(args.path) ||
      (args.append !== undefined && typeof args.append !== 'boolean') ||
      (args.create_parents !== undefined && typeof args.create_parents !== 'boolean')) {
    return false;
  }
  const value = args.data_base64;
  const maxWriteBytes = 64 * 1024;
  if (typeof value !== 'string' || value.length < 4 || value.length > 4 * Math.ceil(maxWriteBytes / 3)) {
    return false;
  }
  const decoded = Buffer.from(value, 'base64');
  return decoded.length >= 1 && decoded.length <= maxWriteBytes && decoded.toString('base64') === value;
}

function validExtras(extras) {
  if (!isObject(extras)) return false;
  const entries = Object.entries(extras);
  if (entries.length > 32) return false;
  return entries.every(([k, v]) => boundedStr(k, 128) &&
    (typeof v === 'string' ? v.length <= 2048 :
      typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))));
}

function validLaunch(args) {
  if (noArgs(args)) return true;
  if (!only(args, 'component', 'action', 'data_uri', 'mime_type', 'categories',
    'extras', 'clear_task', 'wait_for_window', 'environment_rejection_text')) return false;
  return (args.component === undefined || boundedStr(args.component, 256)) &&
    (args.action === undefined || boundedStr(args.action, 256)) &&
    (args.data_uri === undefined || boundedStr(args.data_uri, 2048)) &&
    (args.mime_type === undefined || boundedStr(args.mime_type, 128)) &&
    (args.categories === undefined || (Array.isArray(args.categories) &&
      args.categories.length <= 8 && args.categories.every(c => boundedStr(c, 128)))) &&
    (args.extras === undefined || validExtras(args.extras)) &&
    (args.clear_task === undefined || typeof args.clear_task === 'boolean') &&
    (args.environment_rejection_text === undefined ||
      (boundedStr(args.environment_rejection_text, 512) && args.environment_rejection_text.trim().length > 0)) &&
    (args.wait_for_window === undefined || typeof args.wait_for_window === 'boolean');
}

function validSendBroadcast(args) {
  if (!only(args, 'action', 'component', 'data_uri', 'extras')) return false;
  if (args.action === undefined && args.component === undefined) return false;
  return (args.action === undefined || boundedStr(args.action, 256)) &&
    (args.component === undefined || boundedStr(args.component, 256)) &&
    (args.data_uri === undefined || boundedStr(args.data_uri, 2048)) &&
    (args.extras === undefined || validExtras(args.extras));
}

function validWaitFor(args) {
  if (!only(args, 'selector', 'text', 'text_contains', 'resource_id', 'description',
    'activity_name', 'gone', 'idle_ms', 'timeout_ms', 'poll_ms')) return false;
  const hasCondition = args.selector !== undefined || args.text !== undefined ||
    args.text_contains !== undefined || args.resource_id !== undefined ||
    args.description !== undefined || args.activity_name !== undefined ||
    args.idle_ms !== undefined;
  if (!hasCondition) return false;
  return (args.selector === undefined || validSelector(args.selector)) &&
    (args.text === undefined || (typeof args.text === 'string' && args.text.length <= 512)) &&
    (args.text_contains === undefined || (typeof args.text_contains === 'string' && args.text_contains.length <= 512)) &&
    (args.resource_id === undefined || (typeof args.resource_id === 'string' && args.resource_id.length <= 256)) &&
    (args.description === undefined || (typeof args.description === 'string' && args.description.length <= 512)) &&
    (args.activity_name === undefined || boundedStr(args.activity_name, 256)) &&
    (args.gone === undefined || typeof args.gone === 'boolean') &&
    (args.idle_ms === undefined || isInteger(args.idle_ms, 100, 10_000)) &&
    (args.timeout_ms === undefined || isInteger(args.timeout_ms, 100, 60_000)) &&
    (args.poll_ms === undefined || isInteger(args.poll_ms, 50, 2000));
}

function validPlugins(args) {
  if (noArgs(args)) return true;
  if (!only(args, 'mock_location', 'permissions', 'network', 'biometric')) return false;
  if (args.mock_location !== undefined) {
    const loc = args.mock_location;
    if (!isObject(loc) || !only(loc, 'latitude', 'longitude', 'accuracy') ||
        !Number.isFinite(loc.latitude) || Math.abs(loc.latitude) > 90 ||
        !Number.isFinite(loc.longitude) || Math.abs(loc.longitude) > 180 ||
        (loc.accuracy !== undefined && (!Number.isFinite(loc.accuracy) || loc.accuracy < 0 || loc.accuracy > 100_000))) {
      return false;
    }
  }
  if (args.permissions !== undefined) {
    const perms = args.permissions;
    if (!isObject(perms) || !only(perms, 'mode', 'grant', 'deny') ||
        !['auto_grant', 'auto_deny', 'custom'].includes(perms.mode)) return false;
    for (const key of ['grant', 'deny']) {
      if (perms[key] !== undefined && (!Array.isArray(perms[key]) || perms[key].length > 64 ||
          !perms[key].every(p => boundedStr(p, 128)))) return false;
    }
  }
  if (args.network !== undefined) {
    const net = args.network;
    if (!isObject(net) || !only(net, 'capture', 'offline', 'rules') ||
        (net.capture !== undefined && typeof net.capture !== 'boolean') ||
        (net.offline !== undefined && typeof net.offline !== 'boolean')) return false;
    if (net.rules !== undefined) {
      if (!Array.isArray(net.rules) || net.rules.length > 32) return false;
      for (const rule of net.rules) {
        if (!isObject(rule) || !only(rule, 'id', 'url_contains', 'host', 'method',
            'status_code', 'headers', 'body', 'delay_ms', 'fail_io')) return false;
        if ((rule.id !== undefined && !boundedStr(rule.id, 64)) ||
            (rule.url_contains !== undefined && (typeof rule.url_contains !== 'string' || rule.url_contains.length > 256)) ||
            (rule.host !== undefined && (typeof rule.host !== 'string' || rule.host.length > 128)) ||
            (rule.method !== undefined && (typeof rule.method !== 'string' || rule.method.length > 16)) ||
            (rule.status_code !== undefined && !isInteger(rule.status_code, 100, 599)) ||
            (rule.body !== undefined && (typeof rule.body !== 'string' || rule.body.length > 65536)) ||
            (rule.delay_ms !== undefined && !isInteger(rule.delay_ms, 0, 10_000)) ||
            (rule.fail_io !== undefined && typeof rule.fail_io !== 'boolean')) return false;
        if (rule.headers !== undefined) {
          if (!isObject(rule.headers) || Object.keys(rule.headers).length > 16) return false;
          if (!Object.entries(rule.headers).every(([k, v]) =>
            boundedStr(k, 64) && typeof v === 'string' && v.length <= 512)) return false;
        }
      }
    }
  }
  if (args.biometric !== undefined) {
    const bio = args.biometric;
    if (!isObject(bio) || !only(bio, 'mode', 'error_code', 'error_message') ||
        !['succeed', 'fail', 'cancel', 'none'].includes(bio.mode) ||
        (bio.error_code !== undefined && !isInteger(bio.error_code, -1000, 1000)) ||
        (bio.error_message !== undefined && (typeof bio.error_message !== 'string' || bio.error_message.length > 200))) {
      return false;
    }
  }
  return true;
}

const stepCommands = new Set([
  'wait_for', 'tap', 'long_press', 'swipe', 'type', 'set_text', 'key',
  'scroll_to', 'get_ui_tree', 'sleep', 'assert_visible', 'assert_not_visible',
]);

function validStep(step) {
  if (!isObject(step) || !only(step, 'command', 'args') || typeof step.command !== 'string' ||
      !stepCommands.has(step.command)) return false;
  const stepArgs = step.args === undefined ? {} : step.args;
  if (!isObject(stepArgs)) return false;
  if (step.command === 'sleep') {
    return only(stepArgs, 'ms') && isInteger(stepArgs.ms, 1, 5000);
  }
  if (step.command === 'assert_visible' || step.command === 'assert_not_visible') {
    if (!only(stepArgs, 'selector', 'text', 'text_contains', 'resource_id', 'description', 'activity_name')) {
      return false;
    }
    const hasCond = stepArgs.selector !== undefined || stepArgs.text !== undefined ||
      stepArgs.text_contains !== undefined || stepArgs.resource_id !== undefined ||
      stepArgs.description !== undefined || stepArgs.activity_name !== undefined;
    return hasCond && (stepArgs.selector === undefined || validSelector(stepArgs.selector));
  }
  return validators[step.command](stepArgs);
}

const validators = {
  list_installed_apps: args => only(args, 'user_id', 'offset') &&
    (args.user_id === undefined || isInteger(args.user_id, 0, 2147483647)) &&
    (args.offset === undefined || isInteger(args.offset, 0, 2147483647)),
  attach_app: args => only(args, 'user_id', 'package_name') &&
    isInteger(args.user_id, 0, 2147483647) && isId(args.package_name),
  list_host_apps: args => only(args, 'query', 'offset', 'include_system') &&
    (args.query === undefined || (typeof args.query === 'string' && args.query.length <= 128)) &&
    (args.offset === undefined || isInteger(args.offset, 0, 2147483647)) &&
    (args.include_system === undefined || typeof args.include_system === 'boolean'),
  clone_host_app: args => only(args, 'package_name') && isId(args.package_name),
  install_apk: args => only(args, 'artifact_id', 'split_artifact_ids', 'replace') &&
    isId(args.artifact_id) &&
    (args.split_artifact_ids === undefined || (Array.isArray(args.split_artifact_ids) &&
      args.split_artifact_ids.length >= 1 && args.split_artifact_ids.length <= 16 &&
      args.split_artifact_ids.every(isId))) &&
    (args.replace === undefined || typeof args.replace === 'boolean'),
  launch: validLaunch,
  send_broadcast: validSendBroadcast,
  inspect_guest: noArgs,
  get_guest_launch_trace: noArgs,
  list_guest_files: args => only(args, 'scope', 'path', 'offset') && guestFileScope(args) &&
    (args.path === undefined || args.path === '' || relativeGuestPath(args.path)) &&
    (args.offset === undefined || isInteger(args.offset, 0, 4096)),
  read_guest_file: args => only(args, 'scope', 'path', 'offset', 'length') && guestFileScope(args) &&
    relativeGuestPath(args.path) &&
    (args.offset === undefined || isInteger(args.offset, 0, Number.MAX_SAFE_INTEGER - 32768)) &&
    (args.length === undefined || isInteger(args.length, 1, 32768)),
  write_guest_file: validGuestWrite,
  delete_guest_file: args => only(args, 'scope', 'path') && guestFileScope(args) && relativeGuestPath(args.path),
  get_guest_meminfo: args => only(args, 'package_name', 'pid', 'include_host') &&
    (args.package_name === undefined || isId(args.package_name)) &&
    (args.pid === undefined || isInteger(args.pid, 1, 2147483647)) &&
    (args.include_host === undefined || typeof args.include_host === 'boolean'),
  list_guest_proc: args => only(args, 'pid', 'path') &&
    (args.pid === undefined || isInteger(args.pid, 1, 2147483647)) &&
    (args.path === undefined || (typeof args.path === 'string' && validProcListPath(args.path))),
  read_guest_proc: args => only(args, 'pid', 'path', 'offset', 'length') &&
    (args.pid === undefined || isInteger(args.pid, 1, 2147483647)) &&
    validProcReadPath(args.path) &&
    (args.offset === undefined || isInteger(args.offset, 0, maxProcFileBytes)) &&
    (args.length === undefined || isInteger(args.length, 1, maxProcReadBytes)),
  sample_guest_threads: args => only(args, 'process_name') &&
    (args.process_name === undefined || (typeof args.process_name === 'string' &&
      /^[A-Za-z0-9_.:-]{1,200}$/.test(args.process_name))),
  stop: noArgs,
  get_ui_tree: args => only(args, 'window_id', 'since_revision', 'include_layout_wrappers') &&
    (args.window_id === undefined || isId(args.window_id)) &&
    (args.since_revision === undefined || (isId(args.window_id) && isInteger(args.since_revision, 0, Number.MAX_SAFE_INTEGER))) &&
    (args.include_layout_wrappers === undefined || typeof args.include_layout_wrappers === 'boolean'),
  tap: args => only(args, 'window_id', 'revision', 'node_id', 'selector', 'x_px', 'y_px', 'x_norm', 'y_norm') &&
    optionalWindowRevision(args) && validTarget(args),
  long_press: args => only(args, 'window_id', 'revision', 'node_id', 'selector', 'x_px', 'y_px', 'x_norm', 'y_norm', 'duration_ms') &&
    optionalWindowRevision(args) && validTarget(args) &&
    (args.duration_ms === undefined || isInteger(args.duration_ms, 300, 5000)),
  swipe: args => only(args, 'window_id', 'revision', 'from_px', 'to_px', 'from_norm', 'to_norm', 'duration_ms') &&
    optionalWindowRevision(args) &&
    ((point(args.from_px) && point(args.to_px) && args.from_norm === undefined && args.to_norm === undefined) ||
      (normPoint(args.from_norm) && normPoint(args.to_norm) && args.from_px === undefined && args.to_px === undefined)) &&
    isInteger(args.duration_ms, 50, 2000),
  type: args => only(args, 'window_id', 'revision', 'text', 'node_id', 'selector', 'clear') &&
    optionalWindowRevision(args) && typeof args.text === 'string' && args.text.length <= 4096 &&
    validOptionalTargetNodeOrSelector(args) && (args.clear === undefined || typeof args.clear === 'boolean'),
  set_text: args => only(args, 'window_id', 'revision', 'text', 'node_id', 'selector', 'replace') &&
    optionalWindowRevision(args) && typeof args.text === 'string' && args.text.length <= 4096 &&
    validOptionalTargetNodeOrSelector(args) && (args.replace === undefined || typeof args.replace === 'boolean'),
  key: args => only(args, 'window_id', 'revision', 'key') &&
    optionalWindowRevision(args) &&
    ['back', 'enter', 'delete', 'tab', 'up', 'down', 'left', 'right'].includes(args.key),
  scroll_to: args => only(args, 'window_id', 'selector', 'direction', 'max_swipes', 'container_node_id') &&
    (args.window_id === undefined || isId(args.window_id)) &&
    validSelector(args.selector) &&
    (args.direction === undefined || ['down', 'up', 'left', 'right'].includes(args.direction)) &&
    (args.max_swipes === undefined || isInteger(args.max_swipes, 1, 20)) &&
    (args.container_node_id === undefined || isNodeId(args.container_node_id)),
  wait_for: validWaitFor,
  run_steps: args => only(args, 'steps', 'stop_on_error', 'capture_on_failure') &&
    Array.isArray(args.steps) && args.steps.length >= 1 && args.steps.length <= 32 &&
    args.steps.every(validStep) &&
    (args.stop_on_error === undefined || typeof args.stop_on_error === 'boolean') &&
    (args.capture_on_failure === undefined || typeof args.capture_on_failure === 'boolean'),
  screenshot: args => only(args, 'window_id', 'format', 'max_width_px') &&
    (args.window_id === undefined || isId(args.window_id)) &&
    (args.format === undefined || ['jpeg', 'webp'].includes(args.format)) &&
    (args.max_width_px === undefined || isInteger(args.max_width_px, 64, 1920)),
  get_logs: args => only(args, 'after_cursor', 'limit', 'min_level', 'tag_filter') &&
    (args.after_cursor === undefined || isInteger(args.after_cursor, 0, Number.MAX_SAFE_INTEGER)) &&
    (args.limit === undefined || isInteger(args.limit, 1, 200)) &&
    (args.min_level === undefined || ['V', 'D', 'I', 'W', 'E'].includes(args.min_level)) &&
    (args.tag_filter === undefined || (typeof args.tag_filter === 'string' && args.tag_filter.length <= 128)),
  get_failure_bundle: noArgs,
  get_notifications: args => only(args, 'active_only', 'clear') &&
    (args.active_only === undefined || typeof args.active_only === 'boolean') &&
    (args.clear === undefined || typeof args.clear === 'boolean'),
  get_network_logs: args => only(args, 'after_id', 'limit', 'clear') &&
    (args.after_id === undefined || isInteger(args.after_id, 0, Number.MAX_SAFE_INTEGER)) &&
    (args.limit === undefined || isInteger(args.limit, 1, 200)) &&
    (args.clear === undefined || typeof args.clear === 'boolean'),
  reset_state: args => (args.mode === 'fresh' && only(args, 'mode')) ||
    (args.mode === 'snapshot' && only(args, 'mode', 'snapshot_id', 'snapshot_name', 'allow_version_mismatch') &&
      ((args.snapshot_id !== undefined && isId(args.snapshot_id)) ||
        (args.snapshot_name !== undefined && typeof args.snapshot_name === 'string' && /^[A-Za-z0-9_.-]{1,64}$/.test(args.snapshot_name))) &&
      (args.allow_version_mismatch === undefined || typeof args.allow_version_mismatch === 'boolean')),
  create_snapshot: args => noArgs(args) || (only(args, 'name', 'persistent') &&
    (args.name === undefined || (typeof args.name === 'string' && /^[A-Za-z0-9_.-]{1,64}$/.test(args.name))) &&
    (args.persistent === undefined || typeof args.persistent === 'boolean')),
  list_snapshots: args => only(args, 'package_name') &&
    (args.package_name === undefined || isId(args.package_name)),
  delete_snapshot: args => only(args, 'snapshot_id') && isId(args.snapshot_id),
  memory_list: args => only(args, 'window_id') && (args.window_id === undefined || isId(args.window_id)),
  memory_dump: args => only(args, 'window_id', 'region') && memoryRegion(args),
  memory_read: args => only(args, 'window_id', 'region', 'offset', 'length') &&
    memoryRegion(args) && offset(args) && isInteger(args.length, 1, maxRegionBytes - args.offset),
  memory_write: validMemoryWrite,
  configure_plugins: validPlugins,
  list_test_hooks: noArgs,
  set_test_hook: args => only(args, 'scope', 'hook', 'enabled', 'location') &&
    isId(args.scope) && typeof args.enabled === 'boolean' &&
    ((args.hook === 'offline' && args.location === undefined) ||
     (args.hook === 'mock_location' && (args.location === undefined ||
       (isObject(args.location) && only(args.location, 'latitude', 'longitude') &&
        Number.isFinite(args.location.latitude) && Math.abs(args.location.latitude) <= 90 &&
        Number.isFinite(args.location.longitude) && Math.abs(args.location.longitude) <= 180)))),
  restart_test_guest: args => only(args, 'scope') && isId(args.scope),
  stop_test_guest: args => only(args, 'scope') && isId(args.scope),
  list_hooks: args => only(args, 'package_name') &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)),
  get_hook_status: noArgs,
  upsert_hook_rule: args => only(args, 'id', 'enabled', 'package_name', 'type', 'config') &&
    isId(args.id) &&
    (args.enabled === undefined || typeof args.enabled === 'boolean') &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    ['bound_binder', 'service_method', 'build_field', 'uncaught_exception_guard'].includes(args.type) &&
    isObject(args.config),
  delete_hook_rule: args => only(args, 'id', 'all') &&
    ((args.all === true && args.id === undefined) || (args.all === undefined && isId(args.id))),
  install_hook_dex: args => only(args, 'id', 'entry_class', 'package_name', 'enabled', 'config', 'dex_base64', 'dex_artifact_id') &&
    isId(args.id) &&
    boundedStr(args.entry_class, 256) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.enabled === undefined || typeof args.enabled === 'boolean') &&
    (args.config === undefined || isObject(args.config)) &&
    ((typeof args.dex_base64 === 'string' && args.dex_base64.length >= 16 && args.dex_base64.length <= 262144 && args.dex_artifact_id === undefined) ||
      (isId(args.dex_artifact_id) && args.dex_base64 === undefined)),
  delete_hook_dex: args => only(args, 'id', 'all') &&
    ((args.all === true && args.id === undefined) || (args.all === undefined && isId(args.id))),
  clear_hooks: noArgs,
  list_scripts: args => only(args, 'package_name', 'user_id') &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.user_id === undefined || isInteger(args.user_id, 0, 19999)),
  get_script: args => only(args, 'id') && isId(args.id),
  upsert_script: args => only(args, 'id', 'name', 'description', 'author', 'version', 'package_name',
    'enabled', 'tags', 'settings_schema', 'settings', 'ui_rules', 'behavior_rules',
    'script_js', 'dex_entry_class', 'dex_base64', 'dex_artifact_id') &&
    isId(args.id) &&
    (args.name === undefined || boundedStr(args.name, 100)) &&
    (args.description === undefined || typeof args.description === 'string') &&
    (args.author === undefined || boundedStr(args.author, 64)) &&
    (args.version === undefined || boundedStr(args.version, 32)) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.enabled === undefined || typeof args.enabled === 'boolean') &&
    (args.tags === undefined || Array.isArray(args.tags)) &&
    (args.settings_schema === undefined || Array.isArray(args.settings_schema)) &&
    (args.settings === undefined || isObject(args.settings)) &&
    (args.ui_rules === undefined || Array.isArray(args.ui_rules)) &&
    (args.behavior_rules === undefined || Array.isArray(args.behavior_rules)) &&
    (args.script_js === undefined || (typeof args.script_js === 'string' && args.script_js.length <= 65536)) &&
    (args.dex_entry_class === undefined || boundedStr(args.dex_entry_class, 256)) &&
    (args.dex_base64 === undefined || (typeof args.dex_base64 === 'string' && args.dex_base64.length <= 262144)) &&
    (args.dex_artifact_id === undefined || (isId(args.dex_artifact_id) && args.dex_base64 === undefined)),
  set_script_enabled: args => only(args, 'id', 'enabled') && isId(args.id) && typeof args.enabled === 'boolean',
  update_script_settings: args => only(args, 'id', 'settings') && isId(args.id) && isObject(args.settings),
  delete_script: args => only(args, 'id', 'all') &&
    ((args.all === true && args.id === undefined) || (args.all === undefined && isId(args.id))),
  export_script: args => only(args, 'id') && isId(args.id),
  import_script: args => isObject(args),
  get_script_status: args => only(args, 'package_name', 'user_id') &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.user_id === undefined || isInteger(args.user_id, 0, 19999)),
  reload_scripts: args => only(args, 'package_name') &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)),
  inspect_guest_ui: args => only(args, 'include_invisible', 'text_contains', 'id_contains', 'class_contains', 'max_nodes') &&
    (args.include_invisible === undefined || typeof args.include_invisible === 'boolean') &&
    (args.text_contains === undefined || typeof args.text_contains === 'string') &&
    (args.id_contains === undefined || typeof args.id_contains === 'string') &&
    (args.class_contains === undefined || typeof args.class_contains === 'string') &&
    (args.max_nodes === undefined || isInteger(args.max_nodes, 1, 800)),
  inspect_guest_classes: args => only(args, 'class_name', 'query', 'limit') &&
    (args.class_name === undefined || boundedStr(args.class_name, 256)) &&
    (args.query === undefined || typeof args.query === 'string') &&
    (args.limit === undefined || isInteger(args.limit, 1, 300)),
  inspect_guest_libs: args => only(args, 'filter', 'library', 'symbol_filter', 'limit') &&
    (args.filter === undefined || typeof args.filter === 'string') &&
    (args.library === undefined || boundedStr(args.library, 160)) &&
    (args.symbol_filter === undefined || typeof args.symbol_filter === 'string') &&
    (args.limit === undefined || isInteger(args.limit, 1, 300)),
  inspect_guest_prefs: args => only(args, 'prefs_name') &&
    (args.prefs_name === undefined || boundedStr(args.prefs_name, 160)),
  inspect_guest_instances: args => only(args, 'class_name', 'include_subclasses', 'max_instances',
    'set_field', 'set_value', 'invoke_method', 'instance_index') &&
    boundedStr(args.class_name, 256) &&
    (args.include_subclasses === undefined || typeof args.include_subclasses === 'boolean') &&
    (args.max_instances === undefined || isInteger(args.max_instances, 1, 50)) &&
    (args.set_field === undefined || boundedStr(args.set_field, 128)) &&
    (args.invoke_method === undefined || boundedStr(args.invoke_method, 128)) &&
    (args.instance_index === undefined || isInteger(args.instance_index, -1, 50)),
  invoke_guest_method: args => only(args, 'class_name', 'method_name', 'args', 'field_name', 'set_value') &&
    boundedStr(args.class_name, 256) &&
    (args.method_name === undefined || boundedStr(args.method_name, 128)) &&
    (args.args === undefined || Array.isArray(args.args)) &&
    (args.field_name === undefined || boundedStr(args.field_name, 128)),
  inspect_guest_databases: args => only(args, 'db_name', 'sql', 'limit') &&
    (args.db_name === undefined || boundedStr(args.db_name, 160)) &&
    (args.sql === undefined || typeof args.sql === 'string') &&
    (args.limit === undefined || isInteger(args.limit, 1, 200)),
  memory_maps: args => only(args, 'filter') && (args.filter === undefined || typeof args.filter === 'string'),
  memory_scan: args => only(args, 'filter', 'query', 'mode', 'previous_addresses', 'limit') &&
    typeof args.query === 'string' && args.query.length >= 1 && args.query.length <= 512 &&
    (args.filter === undefined || typeof args.filter === 'string') &&
    (args.mode === undefined || ['aob', 'utf8', 'i32', 'i64', 'f32', 'f64'].includes(args.mode)) &&
    (args.previous_addresses === undefined || Array.isArray(args.previous_addresses)) &&
    (args.limit === undefined || isInteger(args.limit, 1, 250)),
  memory_read_bytes: args => only(args, 'address', 'size') &&
    typeof args.address === 'string' && args.address.length >= 1 && args.address.length <= 32 &&
    (args.size === undefined || isInteger(args.size, 1, 4096)),
  memory_write_bytes: args => only(args, 'address', 'hex', 'code_patch') &&
    typeof args.address === 'string' && args.address.length >= 1 && args.address.length <= 32 &&
    typeof args.hex === 'string' && /^[0-9a-fA-F\s]{2,2048}$/.test(args.hex) &&
    (args.code_patch === undefined || typeof args.code_patch === 'boolean'),
  memory_pointer_chain: args => only(args, 'library', 'offsets', 'size') &&
    (args.library === undefined || typeof args.library === 'string') &&
    Array.isArray(args.offsets) && args.offsets.length >= 1 && args.offsets.length <= 16 &&
    (args.size === undefined || isInteger(args.size, 0, 4096)),
  memory_freeze: args => only(args, 'action', 'id', 'library', 'address', 'offsets', 'value_type', 'value') &&
    (args.action === undefined || ['set', 'remove', 'unfreeze', 'list', 'clear'].includes(args.action)) &&
    (args.id === undefined || isId(args.id)) &&
    (args.library === undefined || typeof args.library === 'string') &&
    (args.address === undefined || typeof args.address === 'string') &&
    (args.offsets === undefined || Array.isArray(args.offsets)) &&
    (args.value_type === undefined || ['i32', 'i64', 'f32', 'f64', 'hex'].includes(args.value_type)),
  native_patch: args => only(args, 'id', 'library', 'offset', 'hex', 'revert') &&
    (args.id === undefined || isId(args.id)) &&
    (args.library === undefined || boundedStr(args.library, 160)) &&
    (args.offset === undefined || typeof args.offset === 'number' || typeof args.offset === 'string') &&
    (args.hex === undefined || /^[0-9a-fA-F\s]{2,512}$/.test(args.hex)) &&
    (args.revert === undefined || typeof args.revert === 'boolean'),
  get_native_trace: args => only(args, 'limit', 'clear') &&
    (args.limit === undefined || isInteger(args.limit, 1, 200)) &&
    (args.clear === undefined || typeof args.clear === 'boolean'),
  get_ssl_logs: args => only(args, 'limit', 'clear') &&
    (args.limit === undefined || isInteger(args.limit, 1, 200)) &&
    (args.clear === undefined || typeof args.clear === 'boolean'),
  trace_start: args => only(args, 'library', 'symbol_filter', 'max_hooks', 'backtrace', 'services', 'ssl_tap', 'ssl_unpin', 'clear') &&
    (args.library === undefined || boundedStr(args.library, 160)) &&
    (args.symbol_filter === undefined || typeof args.symbol_filter === 'string') &&
    (args.max_hooks === undefined || isInteger(args.max_hooks, 1, 24)) &&
    (args.backtrace === undefined || typeof args.backtrace === 'boolean') &&
    (args.services === undefined || Array.isArray(args.services)) &&
    (args.ssl_tap === undefined || typeof args.ssl_tap === 'boolean') &&
    (args.ssl_unpin === undefined || typeof args.ssl_unpin === 'boolean') &&
    (args.clear === undefined || typeof args.clear === 'boolean'),
  trace_stop: noArgs,
  trace_read: args => only(args, 'limit', 'clear') &&
    (args.limit === undefined || isInteger(args.limit, 1, 200)) &&
    (args.clear === undefined || typeof args.clear === 'boolean'),
  eval_script: args => only(args, 'script_js', 'settings', 'allow_hooks') &&
    typeof args.script_js === 'string' && args.script_js.length >= 1 && args.script_js.length <= 65536 &&
    (args.settings === undefined || isObject(args.settings)) &&
    (args.allow_hooks === undefined || typeof args.allow_hooks === 'boolean'),
  traffic_configure: args => only(args, 'ssl_tap', 'ssl_unpin', 'keylog', 'certs', 'capture_http', 'capture_dns', 'libraries', 'clear') &&
    (args.ssl_tap === undefined || typeof args.ssl_tap === 'boolean') &&
    (args.ssl_unpin === undefined || typeof args.ssl_unpin === 'boolean') &&
    (args.keylog === undefined || typeof args.keylog === 'boolean') &&
    (args.certs === undefined || typeof args.certs === 'boolean') &&
    (args.capture_http === undefined || typeof args.capture_http === 'boolean') &&
    (args.capture_dns === undefined || typeof args.capture_dns === 'boolean') &&
    (args.libraries === undefined || (Array.isArray(args.libraries) && args.libraries.length <= 16 && args.libraries.every(s => boundedStr(s, 128)))) &&
    (args.clear === undefined || typeof args.clear === 'boolean'),
  traffic_read: args => only(args, 'limit', 'clear', 'include_keylog', 'include_certs', 'include_sockets', 'protocol', 'peer', 'host') &&
    (args.limit === undefined || isInteger(args.limit, 1, 512)) &&
    (args.clear === undefined || typeof args.clear === 'boolean') &&
    (args.include_keylog === undefined || typeof args.include_keylog === 'boolean') &&
    (args.include_certs === undefined || typeof args.include_certs === 'boolean') &&
    (args.include_sockets === undefined || typeof args.include_sockets === 'boolean') &&
    (args.protocol === undefined || boundedStr(args.protocol, 64)) &&
    (args.peer === undefined || boundedStr(args.peer, 128)) &&
    (args.host === undefined || boundedStr(args.host, 256)),
  traffic_clear: noArgs,
  traffic_export_har: args => only(args, 'run_id', 'package_name', 'user_id', 'protocol', 'peer', 'host', 'save_file', 'inline') &&
    (args.run_id === undefined || isId(args.run_id)) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.user_id === undefined || isInteger(args.user_id, 0, 19999)) &&
    (args.protocol === undefined || boundedStr(args.protocol, 64)) &&
    (args.peer === undefined || boundedStr(args.peer, 128)) &&
    (args.host === undefined || boundedStr(args.host, 256)) &&
    (args.save_file === undefined || typeof args.save_file === 'boolean') &&
    (args.inline === undefined || typeof args.inline === 'boolean'),
  gms_status: args => only(args, 'user_id') &&
    (args.user_id === undefined || isInteger(args.user_id, 0, 19999)),
  install_gms_apk: args => only(args, 'artifact_id', 'user_id') &&
    isId(args.artifact_id) &&
    (args.user_id === undefined || isInteger(args.user_id, 0, 19999)),
  uninstall_gms: args => only(args, 'user_id', 'package_name') &&
    (args.user_id === undefined || isInteger(args.user_id, 0, 19999)) &&
    (args.package_name === undefined || ['com.google.android.gms', 'com.android.vending', 'com.google.android.gsf'].includes(args.package_name)),
  runs_probes: args => only(args, 'package_name') &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)),
  runs_start: args => only(args, 'package_name', 'user_id', 'probes', 'probe_config', 'label', 'launch', 'stop_existing', 'save_preset') &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.user_id === undefined || isInteger(args.user_id, 0, 19999)) &&
    (args.probes === undefined || (Array.isArray(args.probes) && args.probes.length <= 32 && args.probes.every(p => boundedStr(p, 64)))) &&
    (args.probe_config === undefined || isObject(args.probe_config)) &&
    (args.label === undefined || (typeof args.label === 'string' && args.label.length <= 200)) &&
    (args.launch === undefined || typeof args.launch === 'boolean') &&
    (args.stop_existing === undefined || typeof args.stop_existing === 'boolean') &&
    (args.save_preset === undefined || typeof args.save_preset === 'boolean'),
  runs_status: args => only(args, 'run_id', 'package_name', 'user_id') &&
    (args.run_id === undefined || isId(args.run_id)) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.user_id === undefined || isInteger(args.user_id, 0, 19999)),
  runs_stop: args => only(args, 'run_id', 'package_name', 'user_id', 'stop_app') &&
    (args.run_id === undefined || isId(args.run_id)) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.user_id === undefined || isInteger(args.user_id, 0, 19999)) &&
    (args.stop_app === undefined || typeof args.stop_app === 'boolean'),
  runs_list: args => only(args, 'package_name', 'limit') &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.limit === undefined || isInteger(args.limit, 1, 500)),
  runs_get: args => only(args, 'run_id', 'package_name') &&
    isId(args.run_id) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)),
  runs_query: args => only(args, 'run_id', 'package_name', 'stream', 'category', 'layer', 'severity', 'contains', 'last_ms', 'offset', 'limit', 'tail') &&
    isId(args.run_id) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.stream === undefined || boundedStr(args.stream, 64)) &&
    (args.category === undefined || typeof args.category === 'string') &&
    (args.layer === undefined || typeof args.layer === 'string') &&
    (args.severity === undefined || typeof args.severity === 'string') &&
    (args.contains === undefined || typeof args.contains === 'string') &&
    (args.last_ms === undefined || isInteger(args.last_ms, 0, 86_400_000)) &&
    (args.offset === undefined || isInteger(args.offset, 0, 10_000_000)) &&
    (args.limit === undefined || isInteger(args.limit, 1, 1000)) &&
    (args.tail === undefined || typeof args.tail === 'boolean'),
  runs_traffic: args => only(args, 'run_id', 'package_name', 'protocol', 'dir', 'host', 'peer', 'method', 'search', 'contains', 'offset', 'limit', 'include_aux') &&
    isId(args.run_id) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.protocol === undefined || boundedStr(args.protocol, 64)) &&
    (args.dir === undefined || boundedStr(args.dir, 32)) &&
    (args.host === undefined || boundedStr(args.host, 256)) &&
    (args.peer === undefined || boundedStr(args.peer, 128)) &&
    (args.method === undefined || boundedStr(args.method, 16)) &&
    (args.search === undefined || typeof args.search === 'string') &&
    (args.contains === undefined || typeof args.contains === 'string') &&
    (args.offset === undefined || isInteger(args.offset, 0, 10_000_000)) &&
    (args.limit === undefined || isInteger(args.limit, 1, 500)) &&
    (args.include_aux === undefined || typeof args.include_aux === 'boolean'),
  runs_timeline: args => only(args, 'run_id', 'package_name', 'layers', 'severity', 'contains', 'include_logcat', 'last_ms', 'offset', 'limit') &&
    isId(args.run_id) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.layers === undefined || typeof args.layers === 'string') &&
    (args.severity === undefined || typeof args.severity === 'string') &&
    (args.contains === undefined || typeof args.contains === 'string') &&
    (args.include_logcat === undefined || typeof args.include_logcat === 'boolean') &&
    (args.last_ms === undefined || isInteger(args.last_ms, 0, 86_400_000)) &&
    (args.offset === undefined || isInteger(args.offset, 0, 10_000_000)) &&
    (args.limit === undefined || isInteger(args.limit, 1, 1000)),
  runs_maps: args => only(args, 'run_id', 'package_name', 'compare_run_id', 'compare_package_name', 'kind', 'filter', 'contains', 'sort', 'include_regions', 'limit') &&
    isId(args.run_id) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.compare_run_id === undefined || isId(args.compare_run_id)) &&
    (args.compare_package_name === undefined || boundedStr(args.compare_package_name, 160)) &&
    (args.kind === undefined || boundedStr(args.kind, 32)) &&
    (args.filter === undefined || typeof args.filter === 'string') &&
    (args.contains === undefined || typeof args.contains === 'string') &&
    (args.sort === undefined || ['size', 'addr', 'rwx'].includes(args.sort)) &&
    (args.include_regions === undefined || typeof args.include_regions === 'boolean') &&
    (args.limit === undefined || isInteger(args.limit, 1, 1000)),
  runs_export_html: args => only(args, 'run_id', 'package_name', 'save_file', 'inline') &&
    isId(args.run_id) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.save_file === undefined || typeof args.save_file === 'boolean') &&
    (args.inline === undefined || typeof args.inline === 'boolean'),
  runs_export_zip: args => only(args, 'run_id', 'package_name') &&
    isId(args.run_id) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)),
  runs_delete: args => only(args, 'run_id', 'package_name', 'all', 'force', 'keep_latest', 'older_than_days') &&
    (args.run_id === undefined || isId(args.run_id)) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.all === undefined || typeof args.all === 'boolean') &&
    (args.force === undefined || typeof args.force === 'boolean') &&
    (args.keep_latest === undefined || isInteger(args.keep_latest, 0, 500)) &&
    (args.older_than_days === undefined || isInteger(args.older_than_days, 0, 3650)),
  runs_preset_get: args => only(args, 'package_name') &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)),
  runs_preset_set: args => only(args, 'package_name', 'probes', 'probe_config') &&
    boundedStr(args.package_name, 160) &&
    Array.isArray(args.probes) && args.probes.length <= 32 && args.probes.every(p => boundedStr(p, 64)) &&
    (args.probe_config === undefined || isObject(args.probe_config)),
  hooks_inspect: args => only(args, 'package_name', 'user_id', 'layer', 'filter', 'include_methods') &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.user_id === undefined || isInteger(args.user_id, 0, 19999)) &&
    (args.layer === undefined || ['all', 'java', 'native'].includes(args.layer)) &&
    (args.filter === undefined || typeof args.filter === 'string') &&
    (args.include_methods === undefined || typeof args.include_methods === 'boolean'),
  hooks_set_builtin: args => only(args, 'package_name', 'user_id', 'hook_id', 'enabled') &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.user_id === undefined || isInteger(args.user_id, 0, 19999)) &&
    isId(args.hook_id) &&
    typeof args.enabled === 'boolean',
  plugins_install: args => isObject(args) &&
    (args.zip_base64 === undefined || (typeof args.zip_base64 === 'string' && args.zip_base64.length <= 4 * 1024 * 1024)) &&
    (args.bundle === undefined || isObject(args.bundle)),
  plugins_install_preset: args => only(args, 'preset_id', 'package_name', 'enabled', 'ssl_tap', 'ssl_unpin', 'capture_http', 'capture_dns', 'libraries') &&
    (args.preset_id === undefined || isId(args.preset_id)) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.enabled === undefined || typeof args.enabled === 'boolean') &&
    (args.ssl_tap === undefined || typeof args.ssl_tap === 'boolean') &&
    (args.ssl_unpin === undefined || typeof args.ssl_unpin === 'boolean') &&
    (args.capture_http === undefined || typeof args.capture_http === 'boolean') &&
    (args.capture_dns === undefined || typeof args.capture_dns === 'boolean') &&
    (args.libraries === undefined || typeof args.libraries === 'string'),
  plugins_actions: args => only(args, 'plugin_id', 'package_name', 'user_id') &&
    (args.plugin_id === undefined || isId(args.plugin_id)) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.user_id === undefined || isInteger(args.user_id, 0, 19999)),
  plugins_invoke: args => only(args, 'plugin_id', 'action_id', 'id', 'action', 'params', 'package_name', 'user_id') &&
    isId(args.plugin_id ?? args.id) &&
    isId(args.action_id ?? args.action) &&
    (args.params === undefined || isObject(args.params)) &&
    (args.package_name === undefined || boundedStr(args.package_name, 160)) &&
    (args.user_id === undefined || isInteger(args.user_id, 0, 19999)),
  plugins_export_zip: args => only(args, 'id', 'plugin_id', 'include_base64') &&
    isId(args.id ?? args.plugin_id) &&
    (args.include_base64 === undefined || typeof args.include_base64 === 'boolean'),
};

export const isMutation = command =>
  !['get_ui_tree', 'screenshot', 'get_logs', 'get_failure_bundle', 'get_notifications',
    'get_network_logs', 'wait_for', 'inspect_guest', 'sample_guest_threads',
    'get_guest_launch_trace', 'list_guest_files', 'read_guest_file', 'get_guest_meminfo',
    'list_guest_proc', 'read_guest_proc', 'list_installed_apps',
    'list_host_apps', 'list_snapshots', 'memory_list', 'memory_dump', 'memory_read',
    'list_hooks', 'get_hook_status', 'gms_status', 'list_test_hooks',
    'list_scripts', 'get_script', 'export_script', 'get_script_status',
    'inspect_guest_ui', 'inspect_guest_classes', 'inspect_guest_libs', 'inspect_guest_prefs',
    'inspect_guest_instances', 'inspect_guest_databases',
    'memory_maps', 'memory_scan', 'memory_read_bytes', 'memory_pointer_chain',
    'get_native_trace', 'get_ssl_logs', 'trace_read', 'traffic_read', 'traffic_export_har',
    'runs_probes', 'runs_status', 'runs_list', 'runs_get', 'runs_query', 'runs_traffic', 'runs_timeline', 'runs_maps', 'runs_export_html', 'runs_preset_get',
    'hooks_inspect', 'plugins_actions', 'plugins_export_zip'].includes(command);

export const supportedCommands = Object.freeze(Object.keys(validators));

export function validateCommand(body) {
  requireValid(isObject(body), 400, 'invalid_request', 'Request body must be a JSON object');
  requireValid(typeof body.command === 'string' && Object.hasOwn(validators, body.command),
    400, 'invalid_request', `Unknown or unsupported command: ${String(body.command)}`);
  requireValid(isObject(body.args), 400, 'invalid_request', `Command '${body.command}' requires an args object`);
  requireValid(validators[body.command](body.args), 400, 'invalid_request',
    `Invalid args for '${body.command}' (keys: ${Object.keys(body.args).join(', ') || 'none'})`);
  requireValid(body.timeout_ms === undefined || isInteger(body.timeout_ms, 100, 120_000),
    400, 'invalid_request', 'timeout_ms must be an integer between 100 and 120000');
  return { command: body.command, args: body.args, timeout_ms: body.timeout_ms ?? 30_000 };
}

export function canonicalJson(value) {
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  if (isObject(value)) {
    return '{' + Object.keys(value).sort()
      .map(key => JSON.stringify(key) + ':' + canonicalJson(value[key])).join(',') + '}';
  }
  return JSON.stringify(value);
}
