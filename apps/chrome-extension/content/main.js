'use strict';

console.log('[Forensic Email] Content script loaded on:', window.location.href);

function injectPlaceholderSidebar() {
  const rail = document.querySelector('[role="complementary"]');
  if (!rail || rail.querySelector('#fe-sidebar-placeholder')) return;

  const placeholder = document.createElement('div');
  placeholder.id = 'fe-sidebar-placeholder';
  placeholder.textContent = 'Hello from Forensic Email';
  rail.appendChild(placeholder);
  console.log('[Forensic Email] Placeholder sidebar injected.');
}

injectPlaceholderSidebar();

const observer = new MutationObserver(() => {
  injectPlaceholderSidebar();
});

observer.observe(document.body, { childList: true, subtree: true });
