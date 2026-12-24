(() => {
  'use strict';
  // Import path for SKILL.md files. The browser deliberately does NOT
  // parse YAML/frontmatter itself (regex-based frontmatter parsing
  // corrupts escaped quotes/newlines and truncates folded scalars):
  // the file is size-checked here, then parsed server-side by
  // `parse_skill_markdown` (POST /ui/skills/parse), and the canonical
  // rendering returned by the server fills the form.
  const MAX_SKILL_BYTES = 128 * 1024;
  const $ = id => document.getElementById(id);
  const fileInput = $('skill-file');
  const area = $('skill-markdown');
  const err = $('skill-file-error');
  if (!fileInput || !area) return;

  fileInput.addEventListener('change', async () => {
    const file = fileInput.files && fileInput.files[0];
    if (!file) return;
    if (err) err.textContent = '';
    // Reject oversize files before reading them into memory.
    if (file.size > MAX_SKILL_BYTES) {
      if (err) {
        err.textContent = `File is ${file.size} bytes; maximum is ${MAX_SKILL_BYTES} bytes.`;
      }
      fileInput.value = '';
      return;
    }
    let text;
    try {
      text = await file.text();
    } catch {
      if (err) err.textContent = 'Could not read the selected file.';
      return;
    }
    if (text.length > MAX_SKILL_BYTES) {
      if (err) err.textContent = `File exceeds ${MAX_SKILL_BYTES} bytes.`;
      fileInput.value = '';
      return;
    }
    try {
      const res = await fetch('/ui/skills/parse', {
        method: 'POST',
        headers: {
          'content-type': 'text/plain; charset=utf-8',
          'x-csrf-token': area.form.elements.csrf_token.value,
        },
        body: text,
      });
      if (!res.ok) {
        const problem = await res.json().catch(() => ({}));
        if (err) err.textContent = `Could not parse that SKILL.md: ${problem.detail || res.status}`;
        // Choosing the same file again only fires `change` if the input is empty.
        fileInput.value = '';
        return;
      }
      const parsed = await res.json();
      area.value = parsed.markdown;
    } catch {
      if (err) err.textContent = 'Could not reach the server. Check your connection and choose the file again.';
      // Choosing the same file again only fires `change` if the input is empty.
      fileInput.value = '';
    }
  });
})();
