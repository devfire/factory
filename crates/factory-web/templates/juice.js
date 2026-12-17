(function () {
  'use strict';
  // Runs list: client-side search + status filter over server-rendered rows
  const runsBody = document.getElementById('runsBody');
  if (runsBody) {
    const searchInput = document.getElementById('searchInput');
    const filterBtns = document.querySelectorAll('.filter-btn');
    const emptyRow = document.getElementById('emptyRow');
    let activeFilter = 'all';
    let searchQuery = '';
    function applyFilter() {
      const q = searchQuery.trim().toLowerCase();
      let visible = 0;
      runsBody.querySelectorAll('tr[data-status]').forEach((row) => {
        const matchesFilter = activeFilter === 'all' || row.dataset.status === activeFilter;
        const matchesQuery = !q || (row.dataset.search || '').includes(q);
        row.style.display = matchesFilter && matchesQuery ? '' : 'none';
        if (matchesFilter && matchesQuery) visible += 1;
      });
      if (emptyRow) emptyRow.style.display = visible ? 'none' : '';
    }
    filterBtns.forEach((btn) => {
      btn.addEventListener('click', () => {
        filterBtns.forEach((b) => {
          b.classList.remove('active');
          b.setAttribute('aria-selected', 'false');
        });
        btn.classList.add('active');
        btn.setAttribute('aria-selected', 'true');
        activeFilter = btn.dataset.filter;
        applyFilter();
      });
    });
    if (searchInput) {
      searchInput.addEventListener('input', (e) => {
        searchQuery = e.target.value;
        applyFilter();
      });
      document.addEventListener('keydown', (e) => {
        if (e.key === '/' && document.activeElement !== searchInput) {
          e.preventDefault();
          searchInput.focus();
        }
      });
    }
    applyFilter();
  }
})();
