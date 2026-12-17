(() => {
  'use strict';

  const input = document.getElementById('apiKey');
  const toggle = document.querySelector('[data-toggle-key]');
  const form = document.querySelector('.login-form');
  const submit = document.querySelector('[data-submit]');
  if (!input || !form || !submit) return;

  // Show/hide the key. The value stays in the password field either way;
  // it is only ever submitted to /ui/login, never stored.
  toggle?.addEventListener('click', () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    toggle.setAttribute('aria-pressed', String(show));
    toggle.setAttribute('aria-label', show ? 'Hide API key' : 'Show API key');
    input.focus();
  });

  // Tactile loading state while the (full-page) sign-in round-trips.
  form.addEventListener('submit', () => {
    submit.classList.add('is-loading');
    submit.querySelector('.login-submit-label').textContent = 'Signing in…';
  });
})();
