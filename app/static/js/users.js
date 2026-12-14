document.addEventListener("DOMContentLoaded", () => {
  const fileInput = document.getElementById("csvFileInput");
  const textInput = document.getElementById("csvTextInput");
  const previewBox = document.getElementById("csvPreviewBox");

  function renderCsvPreview(raw) {
    if (!previewBox) return;
    const lines = raw
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);

    if (lines.length < 2) {
      previewBox.hidden = true;
      return;
    }
    const rowCount = lines.length - 1;
    previewBox.hidden = false;
    previewBox.textContent = `Ready to process ${rowCount} CSV user row(s) (header: ${lines[0]}).`;
  }

  if (textInput) {
    textInput.addEventListener("input", () => renderCsvPreview(textInput.value));
  }

  if (fileInput) {
    fileInput.addEventListener("change", () => {
      const file = fileInput.files && fileInput.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => renderCsvPreview(String(reader.result || ""));
      reader.readAsText(file);
    });
  }
});
