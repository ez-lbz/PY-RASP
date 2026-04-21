(function () {
  function formatTs(node) {
    const raw = Number(node.dataset.ts || node.textContent || 0);
    if (!raw || Number.isNaN(raw)) {
      return;
    }
    const date = new Date(raw * 1000);
    if (Number.isNaN(date.getTime())) {
      return;
    }
    node.title = node.textContent || "";
    node.textContent = date.toLocaleString();
  }

  document.querySelectorAll("[data-ts]").forEach(formatTs);

  const seconds = Number(document.body.dataset.refreshSeconds || 0);
  if (!seconds || Number.isNaN(seconds)) {
    return;
  }
  const path = window.location.pathname;
  if (!path.startsWith('/console')) {
    return;
  }
  window.setTimeout(() => {
    window.location.reload();
  }, seconds * 1000);
})();
