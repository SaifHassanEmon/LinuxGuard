document.addEventListener("DOMContentLoaded", () => {
  const modeInput = document.getElementById("chmodModeInput");
  const chmodPathInput = document.getElementById("chmodPathInput");
  const chownPathInput = document.getElementById("chownPathInput");
  const checkboxes = Array.from(
    document.querySelectorAll("#chmodMatrix input[type='checkbox'][data-bit]")
  );

  function syncCheckboxesFromMode() {
    if (!modeInput || !/^[0-7]{3,4}$/.test(modeInput.value.trim())) return;
    const padded = modeInput.value.trim().padStart(4, "0");
    const owner = parseInt(padded[1], 8);
    const group = parseInt(padded[2], 8);
    const others = parseInt(padded[3], 8);
    const combined = (owner << 6) | (group << 3) | others;

    checkboxes.forEach((cb) => {
      const bitOctal = parseInt(cb.getAttribute("data-bit"), 8);
      cb.checked = (combined & bitOctal) === bitOctal;
    });
  }

  function syncModeFromCheckboxes() {
    if (!modeInput) return;
    let total = 0;
    checkboxes.forEach((cb) => {
      if (cb.checked) {
        total += parseInt(cb.getAttribute("data-bit"), 8);
      }
    });
    modeInput.value = total.toString(8).padStart(4, "0");
  }

  checkboxes.forEach((cb) => cb.addEventListener("change", syncModeFromCheckboxes));
  if (modeInput) {
    modeInput.addEventListener("input", syncCheckboxesFromMode);
  }

  document.querySelectorAll(".select-sandbox-target").forEach((btn) => {
    btn.addEventListener("click", () => {
      const path = btn.getAttribute("data-path") || "";
      const mode = btn.getAttribute("data-mode") || "0644";
      if (chmodPathInput) chmodPathInput.value = path;
      if (chownPathInput) chownPathInput.value = path;
      if (modeInput) {
        modeInput.value = mode;
        syncCheckboxesFromMode();
      }
    });
  });
});
