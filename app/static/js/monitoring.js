document.addEventListener("DOMContentLoaded", () => {
  const quickFilter = document.getElementById("tableQuickFilter");
  if (!quickFilter) return;

  quickFilter.addEventListener("input", () => {
    const query = quickFilter.value.trim().toLowerCase();
    document.querySelectorAll(".filterable-table tbody tr").forEach((row) => {
      const text = row.textContent.toLowerCase();
      row.style.display = !query || text.includes(query) ? "" : "none";
    });
  });
});
