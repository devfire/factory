  restoreDraft();
  // A restored draft's typed text, or a stored definition the server could not
  // load, has to be read back before the canvas can be trusted.
  if (!S.visualDirty && (init.defError || (!$('btnDiscard').hidden && S.yamlDirty))) { S.yamlPending = true; validateYaml(S.yaml); }
  render();
