  // Transitions and the non-task states (choice, approval, pass, fail).
  const COMBINATORS = ['and', 'or', 'not'];
  const NO_TARGET = 'Choose a target state.';
  const newCondition = () => ({ boolean_equals: { variable: '$.ok', value: true } });

  function transitionControls(st) {
    return [
      stateSelect('next', 'Next', st.next, v => { if (v) { st.next = v; delete st.end; } else delete st.next; },
        { warn: st.end || hasState(st.next) ? '' : 'Choose Next or tick End.' }),
      checkbox('end', 'End', st.end, on => { st.end = on; if (on) delete st.next; }),
    ];
  }

  // Converts a comparison value to the operator's type; `lost` when it cannot be.
  function coerceValue(op, v) {
    if (op === 'string_equals') return { value: String(v ?? '') };
    if (op.startsWith('numeric')) {
      const n = String(v ?? '').trim() ? Number(v) : NaN;
      return Number.isFinite(n) ? { value: n } : { value: 0, lost: true };
    }
    const known = v === true || v === false || v === 'true' || v === 'false';
    return known ? { value: String(v) === 'true' } : { value: true, lost: true };
  }

  // Changes a condition's operator, or returns why that would discard input.
  function convertCondition(cond, op) {
    const [from] = Object.keys(cond), body = cond[from];
    const children = from === 'not' ? [body] : body;
    if (op === 'and' || op === 'or') return { condition: { [op]: COMBINATORS.includes(from) ? children : [cond] } };
    if (op === 'not') return { condition: { not: (from === 'and' || from === 'or') && body.length === 1 ? body[0] : cond } };
    if (COMBINATORS.includes(from)) {
      if (children.length > 1) return { error: 'Remove all but one nested condition first.' };
      return convertCondition(children[0] || newCondition(), op);
    }
    const { value, lost } = coerceValue(op, body.value);
    return { condition: { [op]: { variable: body.variable, value } }, lost: lost ? String(body.value) : undefined };
  }

  // `rule` owns the control keys, `path` names the fields, `set` replaces `cond`.
  function conditionControls(rule, cond, path, set) {
    const [op] = Object.keys(cond), body = cond[op], slot = `rule${uid(rule)}:${path}`;
    const opSelect = control(`${path}.op`, 'Condition', op, to => {
      const { condition, error, lost } = convertCondition(cond, to);
      if (error) return error;
      if (lost !== undefined) {
        const fresh = condition[to];
        rejected.set(rejectionKey(fresh, `value${uid(fresh)}`), { owner: fresh, label: 'Value', text: to.startsWith('numeric') ? lost : '', error: `“${lost}” is not a valid value for ${to}; enter a new one.` });
      }
      return () => set(condition);
    }, { type: 'select', key: `${slot}.op`, owner: cond, options: [...OPS, ...COMBINATORS].map(o => [o, o]) });

    if (op === 'not') return group(slot, opSelect, conditionControls(rule, body, `${path}.not`, c => { cond.not = c; }));
    if (op === 'and' || op === 'or') {
      return group(slot, opSelect, ...body.map((child, i) => group(`child${i}`,
        conditionControls(rule, child, `${path}.${i}`, c => { body[i] = c; }),
        button(`${path}.${i}.remove`, 'Remove condition', () => markVisual(() => body.splice(i, 1))))),
      button(`${path}.add`, '+ Add condition', () => markVisual(() => body.push(newCondition()))),
      note(body.length ? '' : 'Add at least one condition.', 'wfe-warn'));
    }
    const key = `value${uid(body)}`, label = 'Value', owner = body;
    const boolean = op === 'boolean_equals' || op === 'is_present';
    const value = boolean
      ? control(`${path}.value`, label, String(body.value), v => (v ? () => { body.value = v === 'true'; } : 'Pick true or false.'),
        { key, owner, type: 'select', options: [['', '—'], ['true', 'true'], ['false', 'false']] })
      : control(`${path}.value`, label, String(body.value ?? ''), text => {
        if (op === 'string_equals') return () => { body.value = text; };
        const { value: n, lost } = coerceValue(op, text);
        return lost ? 'Enter a number.' : () => { body.value = n; };
      }, { key, owner });
    return group(slot, opSelect,
      control(`${path}.variable`, 'Variable', body.variable || '', v => () => { body.variable = v; },
        { key: `variable${uid(body)}`, owner, warn: /^\$(\.[A-Za-z0-9_-]+)*$/.test(body.variable) ? '' : 'Expected “$” or “$.field.subfield”.' }),
      value);
  }

  function choiceControls(st) {
    const rules = (st.choices ||= []).map((c, i) => group(`rule${uid(c)}`,
      h('strong', { text: `Choice #${i + 1}` }),
      conditionControls(c, c.condition ||= newCondition(), `choices.${i}`, cond => { c.condition = cond; }),
      stateSelect(`choices.${i}.next`, 'Next', c.next, v => { c.next = v; }, { key: `rule${uid(c)}.next`, owner: c, warn: hasState(c.next) ? '' : NO_TARGET }),
      button(`choices.${i}.remove`, 'Remove', () => markVisual(() => st.choices.splice(i, 1)))));
    return [
      ...rules,
      button('choices.add', '+ Add choice', () => markVisual(() => st.choices.push({ condition: newCondition(), next: '' }))),
      stateSelect('default', 'Default', st.default, v => put(st, 'default', v)),
    ];
  }

  function waitControls(st) {
    const target = (f, label) => stateSelect(f, label, st[f], v => { st[f] = v; }, { warn: hasState(st[f]) ? '' : NO_TARGET });
    return [
      control('prompt', 'Prompt', st.prompt || '', v => () => { st.prompt = v; }, { type: 'textarea', warn: st.prompt?.trim() ? '' : 'A prompt is required.' }),
      control('plan_artifact', 'Plan artifact', st.plan_artifact ?? '', v => () => put(st, 'plan_artifact', v), { placeholder: 'plan.md' }),
      numberControl('timeout_secs', 'Timeout (secs)', st.timeout_secs, 604800, v => put(st, 'timeout_secs', v), { placeholder: '86400' }),
      target('on_approve', 'On approve'), target('on_reject', 'On reject'),
    ];
  }

  const passControls = st => [
    jsonControl('result', 'Result (JSON)', st.result ?? undefined, () => '', v => { if (v === undefined || v === null) delete st.result; else st.result = v; }),
    ...transitionControls(st),
  ];

  const failControls = st => [
    control('error_code', 'Error code', st.error_code || '', v => () => { st.error_code = v; }, { warn: st.error_code?.trim() ? '' : 'An error code is required.' }),
    control('cause', 'Cause', st.cause || '', v => () => { st.cause = v; }, { type: 'textarea', rows: 2, warn: st.cause?.trim() ? '' : 'A cause is required.' }),
  ];
