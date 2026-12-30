  // Task states: every field of TaskState and TaskAction in factory-dsl's ast.rs.
  const MAX_OUTPUT = 10485760;
  const ACTION_DEFAULTS = { omp_yolo: { kind: 'omp_yolo', prompt: '', model: '' }, command: { kind: 'command', argv: [] }, git_publish: { kind: 'git_publish' } };
  const HARNESS_FIELDS = ['workspace', 'network', 'inputs', 'outputs', 'publish_revision', 'max_output_bytes'];
  const SHARED_FIELDS = { omp_yolo: HARNESS_FIELDS, command: HARNESS_FIELDS, git_publish: ['network'] };
  const actionMemory = new WeakMap(); // state -> fields of the kinds switched away from

  // Fields common to both kinds follow the switch; the rest comes back when the
  // old kind is selected again.
  function switchAction(st, kind) {
    const old = st.action, mem = actionMemory.get(st) || { shared: {}, kinds: {} };
    mem.kinds[old.kind] = old;
    // omp_yolo has no network value of its own (it is always the default),
    // so its absence must not erase the value remembered from other kinds.
    for (const f of SHARED_FIELDS[old.kind]) { if (!(f === 'network' && old.kind === 'omp_yolo')) put(mem.shared, f, old[f]); }
    const next = clone(mem.kinds[kind] || ACTION_DEFAULTS[kind]);
    for (const f of SHARED_FIELDS[kind]) put(next, f, mem.shared[f] === undefined ? undefined : clone(mem.shared[f]));
    // The validator rejects network: disabled for omp_yolo (#489); dropping
    // it lets the default (enabled) apply instead of carrying it over.
    if (kind === 'omp_yolo') delete next.network;
    st.action = next; actionMemory.set(st, mem);
  }

  const lines = text => text.split('\n').map(s => s.trim()).filter(Boolean);
  const isStrings = v => Array.isArray(v) && v.every(s => typeof s === 'string');
  const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v);
  const badPath = p => new TextEncoder().encode(p).length > 256 || p.startsWith('/') || p.includes('\\') || p.split('/').some(s => s === '' || s === '.' || s === '..');

  const textControl = (a, f, label, opts) => control(`action.${f}`, label, a[f] ?? '', v => () => put(a, f, v), opts);
  const choiceControl = (a, f, label, fallback, values) => control(`action.${f}`, label, a[f] ?? fallback, v => () => { a[f] = v; }, { type: 'select', options: values.map(v => [v, v]) });
  const flag = (a, f, label) => checkbox(`action.${f}`, label, a[f], v => { a[f] = v; });
  const pathList = (a, f, label) => control(`action.${f}`, label, (a[f] || []).join('\n'), text => () => put(a, f, lines(text).length ? lines(text) : undefined),
    { type: 'textarea', rows: 2, placeholder: 'one relative path per line', warn: (a[f] || []).some(badPath) ? 'Paths must be relative, without “.”, “..” or empty segments.' : '' });

  function modelControls(a) {
    const provider = /^(anthropic|openai|openrouter|google|gemini|bedrock)\/\s*\S/.exec(a.model || '')?.[1]?.replace('gemini', 'google');
    const pin = a.llm_provider_ref, kind = /^([a-z0-9][a-z0-9_-]{0,63})-[0-9a-f]{12}$/.exec(pin || '')?.[1];
    const pinWarn = !pin ? '' : !kind ? 'Expected <kind>-<12 hex>.' : provider && kind !== provider ? `Pin kind “${kind}” does not match the model provider “${provider}”.` : '';
    return [
      control('action.model', 'Model', a.model || '', v => () => { a.model = v; },
        { placeholder: '<provider>/<model>', warn: provider ? '' : 'Required: <provider>/<model> (anthropic, openai, openrouter, google, gemini or bedrock).' }),
      textControl(a, 'llm_provider_ref', 'LLM provider ref (optional pin)', { placeholder: '<kind>-<12 hex>', warn: pinWarn }),
      control('action.prompt', 'Prompt', a.prompt || '', v => () => { a.prompt = v; }, { type: 'textarea', rows: 6, warn: a.prompt?.trim() ? '' : 'A prompt is required.' }),
      textControl(a, 'output_schema', 'Output schema (optional)', { type: 'textarea' }),
    ];
  }

  // skills: absent mounts every tenant skill, [] mounts none.
  function skillControls(a) {
    const limited = Array.isArray(a.skills);
    return [
      checkbox('action.limit_skills', 'Choose skills (off: mount all)', limited, on => { if (on) a.skills = []; else delete a.skills; }),
      limited && control('action.skills', 'Skills (one per line; empty: none)', a.skills.join('\n'), text => () => { a.skills = lines(text); }, { type: 'textarea' }),
    ];
  }

  function mcpControls(a) {
    const refs = Array.isArray(a.mcp_servers) ? a.mcp_servers : [];
    const nameOf = r => (typeof r === 'string' ? r : r?.name);
    const tenant = Array.isArray(init.mcpServers) ? init.mcpServers : [];
    const servers = [...tenant, ...refs.map(nameOf).filter(n => !tenant.some(s => s.name === n)).map(name => ({ name, unknown: true }))];
    // Replaces (or with null removes) one server's ref, keeping the list order.
    const setRef = (name, ref) => {
      const list = [...(a.mcp_servers || [])], at = list.findIndex(r => nameOf(r) === name);
      list.splice(at < 0 ? list.length : at, at < 0 ? 0 : 1, ...(ref === null ? [] : [ref]));
      put(a, 'mcp_servers', list.length ? list : undefined);
    };
    const rows = servers.map(srv => {
      const ref = refs.find(r => nameOf(r) === srv.name);
      const ceiling = srv.unknown ? 'Not a tenant MCP server' : srv.bound ? (srv.ceiling_copy || '') : 'Not bound to this workflow';
      return group(`mcp:${srv.name}`,
        checkbox(`mcp.${srv.name}`, `${srv.name} — ${ceiling}`, ref !== undefined, on => setRef(srv.name, on ? srv.name : null)),
        ref !== undefined && control(`mcp.${srv.name}.tools`, 'allowed_tools (comma-separated, empty = binding ceiling)', ref?.allowed_tools?.join(', ') ?? '', text => () => {
          const list = text.split(',').map(s => s.trim()).filter(Boolean);
          setRef(srv.name, list.length ? { name: srv.name, allowed_tools: list } : srv.name);
        }, { placeholder: srv.binding_allowed_tools ? srv.binding_allowed_tools.join(', ') : 'All tools (includes any current and future tools exposed by this server)' }));
    });
    return h('div', { class: 'wfe-group wfe-mcp', 'data-k': 'mcp' }, h('strong', { text: 'MCP Servers' }),
      !servers.length && h('p', { text: 'No tenant MCP servers available. Bind a server to this workflow first.' }), ...rows);
  }

  function commandControls(a) {
    return [
      jsonControl('action.argv', 'argv (JSON)', a.argv || [], v => (isStrings(v) ? '' : 'argv must be a JSON array of strings.'), v => { a.argv = v || []; }),
      jsonControl('action.env', 'Environment (JSON object)', a.env && Object.keys(a.env).length ? a.env : undefined, v => {
        if (!isObject(v) || !isStrings(Object.values(v))) return 'env must be a JSON object with string values.';
        const bad = Object.keys(v).find(k => !/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(k));
        return bad === undefined ? '' : `Invalid variable name “${bad}”.`;
      }, v => put(a, 'env', v), { placeholder: '{"NAME": "value"}' }),
    ];
  }

  function publishControls(a) {
    const set = ['change_request_base', 'change_request_title', 'change_request_body'].filter(f => a[f]).length;
    return [
      textControl(a, 'change_request_base', 'PR/MR base', { warn: set && set < 3 ? 'Set base, title and body together, or none.' : '' }),
      textControl(a, 'change_request_title', 'PR/MR title'),
      textControl(a, 'change_request_body', 'PR/MR body', { type: 'textarea' }),
    ];
  }

  function actionControls(st, a) {
    const harness = a.kind !== 'git_publish';
    const specific = a.kind === 'omp_yolo' ? [...modelControls(a), ...skillControls(a), mcpControls(a)] : a.kind === 'command' ? commandControls(a) : publishControls(a);
    return [
      control('action.kind', 'Action', a.kind, kind => () => switchAction(st, kind), { type: 'select', options: Object.keys(ACTION_DEFAULTS).map(k => [k, k]) }),
      ...specific,
      ...(harness ? [choiceControl(a, 'workspace', 'Workspace', 'read_only', ['read_only', 'writable_worktree'])] : []),
      // omp_yolo requires network: enabled, so the control is not offered
      // for it at all (#489).
      ...(a.kind === 'omp_yolo' ? [] : [choiceControl(a, 'network', 'Network', a.kind === 'command' ? 'disabled' : 'enabled', ['disabled', 'enabled'])]),
      ...(harness ? [
        pathList(a, 'inputs', 'Inputs'), pathList(a, 'outputs', 'Outputs'),
        a.kind === 'omp_yolo' && flag(a, 'require_approval_binding', 'Require approval binding'),
        a.kind === 'omp_yolo' && flag(a, 'include_workflow_snapshot', 'Include workflow snapshot'),
        flag(a, 'publish_revision', 'Publish revision'),
        numberControl('action.max_output_bytes', 'Max output (bytes, optional)', a.max_output_bytes, MAX_OUTPUT, v => put(a, 'max_output_bytes', v),
          { placeholder: S.def.default_max_output_bytes ?? 'workflow default' }),
      ] : []),
    ];
  }

  // Shape checks mirroring RetryRule/CatchRule (both deny unknown fields).
  const rulesProblem = (fields, required) => v => {
    if (!Array.isArray(v) || !v.every(isObject)) return 'Enter a JSON array of rule objects.';
    for (const rule of v) {
      for (const [k, value] of Object.entries(rule)) {
        if (!Object.prototype.hasOwnProperty.call(fields, k)) return `Unknown rule field “${k}”.`;
        if (!fields[k](value)) return `Wrong type for “${k}”.`;
      }
      const missing = required.find(k => !(k in rule)); if (missing) return `Each rule needs “${missing}”.`;
    }
    return '';
  };
  const isCount = v => Number.isInteger(v) && v >= 0;
  const retryProblem = rulesProblem({ error_equals: isStrings, max_attempts: isCount, initial_interval_secs: isCount, max_interval_secs: isCount, backoff_rate: v => typeof v === 'number' }, ['error_equals']);
  const catchProblem = rulesProblem({ error_equals: isStrings, next: v => typeof v === 'string', failure_artifact: v => v === null || typeof v === 'string' }, ['error_equals', 'next']);

  function taskControls(st) {
    const a = st.action ||= { kind: 'command', argv: [] };
    return [
      ...actionControls(st, a),
      control('idempotency', 'Idempotency', st.idempotency || '', v => () => { st.idempotency = v || null; },
        { type: 'select', options: [['', `default (${a.kind === 'git_publish' ? 'requires_reconciliation' : 'safe_to_repeat'})`], ['safe_to_repeat', 'safe_to_repeat'], ['requires_reconciliation', 'requires_reconciliation']] }),
      ...transitionControls(st),
      jsonControl('retry', 'Retry rules (JSON)', st.retry || [], retryProblem, v => { st.retry = v || []; }),
      jsonControl('catch', 'Catch rules (JSON)', st.catch || [], catchProblem, v => { st.catch = v || []; },
        { warn: (st.catch || []).some(c => !hasState(c.next)) ? 'A catch rule has no existing target state.' : '' }),
    ];
  }
