/* SigmaForge — Batch conversion UI logic */

let batchResults = [];

document.addEventListener("DOMContentLoaded", () => {
    const dropzone = document.getElementById("dropzone");
    const fileInput = document.getElementById("fileInput");

    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropzone.classList.add("drag-over");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("drag-over"));
    dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropzone.classList.remove("drag-over");
        handleFiles(e.dataTransfer.files);
    });
    fileInput.addEventListener("change", () => handleFiles(fileInput.files));

    document.getElementById("downloadAllBtn").addEventListener("click", downloadAll);
});

async function handleFiles(fileList) {
    if (!fileList.length) return;

    const sourceFormat = document.getElementById("batchSource").value;
    const targetFormat = document.getElementById("batchTarget").value;

    const formData = new FormData();
    for (const f of fileList) {
        formData.append("files", f);
    }
    formData.append("source_format", sourceFormat);
    formData.append("target_format", targetFormat);

    try {
        const resp = await fetch("/api/batch", {
            method: "POST",
            body: formData,
        });
        const data = await resp.json();
        batchResults = data.results || [];
        renderBatchResults(batchResults);
    } catch (err) {
        alert(`Batch conversion failed: ${err.message}`);
    }
}

function renderBatchResults(results) {
    const container = document.getElementById("batchResults");
    const table = document.getElementById("batchTable");
    const successEl = document.getElementById("batchSuccess");
    const failedEl = document.getElementById("batchFailed");

    const succeeded = results.filter((r) => r.success).length;
    const failed = results.length - succeeded;

    successEl.textContent = `${succeeded} succeeded`;
    failedEl.textContent = `${failed} failed`;

    table.innerHTML = results
        .map(
            (r) => `
        <div class="batch-row">
            <span class="filename">${escapeHtml(r.filename)}</span>
            <span class="status-badge ${r.success ? "ok" : "err"}">${r.success ? "OK" : "FAIL"}</span>
            ${r.error ? `<span style="font-size:0.75rem;color:var(--red)">${escapeHtml(r.error)}</span>` : ""}
            ${r.warnings && r.warnings.length ? `<span style="font-size:0.75rem;color:var(--yellow)">${r.warnings.length} warning(s)</span>` : ""}
        </div>`
        )
        .join("");

    container.style.display = "block";
}

async function downloadAll() {
    const targetFormat = document.getElementById("batchTarget").value;
    const rules = batchResults
        .filter((r) => r.success)
        .map((r) => ({
            filename: r.filename,
            content: r.converted || "",
        }));

    if (!rules.length) {
        alert("No successful conversions to download.");
        return;
    }

    try {
        const resp = await fetch("/api/batch/download", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ rules, target_format: targetFormat }),
        });

        const blob = await resp.blob();
        const a = document.createElement("a");
        a.href = URL.createObjectURL(blob);
        a.download = `sigmaforge_batch.zip`;
        a.click();
        URL.revokeObjectURL(a.href);
    } catch (err) {
        alert(`Download failed: ${err.message}`);
    }
}

function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}
