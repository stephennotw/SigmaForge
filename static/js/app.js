/* SigmaForge — Main converter UI logic */

const SAMPLES = {
    yara: `rule Ransomware_WannaCry : ransomware {
    meta:
        description = "Detects WannaCry ransomware indicators"
        author = "Security Analyst"
        severity = "critical"
        reference = "https://www.us-cert.gov/ncas/alerts/TA17-132A"

    strings:
        $s1 = "WanaCrypt0r" ascii nocase
        $s2 = "WANNACRY" ascii nocase
        $s3 = "tasksche.exe" ascii
        $s4 = "mssecsvc.exe" ascii
        $s5 = "@WanaDecryptor@" ascii
        $s6 = "icacls . /grant Everyone:F /T /C /Q" ascii
        $reg1 = "SOFTWARE\\\\WanaCrypt0r" ascii

    condition:
        3 of them
}`,
    sigma: `title: Suspicious PowerShell Download Cradle
id: 3b6ab547-8ec2-4991-b21f-a52de4f68af7
status: experimental
level: high
description: Detects suspicious PowerShell download patterns commonly used in malware delivery
author: Security Analyst
date: 2025/01/15
tags:
    - attack.execution
    - attack.t1059.001
    - attack.t1105
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        CommandLine|contains:
            - 'Invoke-WebRequest'
            - 'Invoke-Expression'
            - 'DownloadString'
            - 'DownloadFile'
            - 'Start-BitsTransfer'
            - 'Net.WebClient'
    condition: selection
falsepositives:
    - Legitimate admin scripts
    - Software deployment tools`,
    suricata: `alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Possible Cobalt Strike Beacon C2"; content:"GET"; http_method; content:"/api/v1/check"; http_uri; content:"Mozilla/5.0"; http_user_agent; classtype:trojan-activity; sid:2025001; rev:1;)`,
};

let sourceEditor, targetEditor;

document.addEventListener("DOMContentLoaded", () => {
    initEditors();
    bindEvents();
    updateLabels();
});

function initEditors() {
    sourceEditor = CodeMirror(document.getElementById("sourceEditor"), {
        mode: "yaml",
        theme: "dracula",
        lineNumbers: true,
        lineWrapping: true,
        tabSize: 4,
        indentWithTabs: false,
        value: SAMPLES.yara,
    });

    targetEditor = CodeMirror(document.getElementById("targetEditor"), {
        mode: "yaml",
        theme: "dracula",
        lineNumbers: true,
        lineWrapping: true,
        tabSize: 4,
        indentWithTabs: false,
        readOnly: true,
        value: "// Converted rule will appear here...",
    });
}

function bindEvents() {
    document.getElementById("convertBtn").addEventListener("click", doConvert);
    document.getElementById("swapBtn").addEventListener("click", swapFormats);
    document.getElementById("clearBtn").addEventListener("click", () => {
        sourceEditor.setValue("");
        sourceEditor.focus();
    });
    document.getElementById("loadSampleBtn").addEventListener("click", loadSample);
    document.getElementById("copyResultBtn").addEventListener("click", copyResult);
    document.getElementById("downloadBtn").addEventListener("click", downloadResult);
    document.getElementById("pasteBtn").addEventListener("click", async () => {
        try {
            const text = await navigator.clipboard.readText();
            sourceEditor.setValue(text);
        } catch {
            alert("Clipboard access denied. Paste manually with Ctrl+V.");
        }
    });

    document.getElementById("sourceFormat").addEventListener("change", updateLabels);
    document.getElementById("targetFormat").addEventListener("change", updateLabels);

    // Ctrl+Enter to convert
    document.addEventListener("keydown", (e) => {
        if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
            e.preventDefault();
            doConvert();
        }
    });
}

function updateLabels() {
    const src = document.getElementById("sourceFormat").value.toUpperCase();
    const tgt = document.getElementById("targetFormat").value.toUpperCase();
    document.getElementById("sourceLabel").textContent = `${src} Rule`;
    document.getElementById("targetLabel").textContent = `${tgt} Rule`;
}

function swapFormats() {
    const srcSel = document.getElementById("sourceFormat");
    const tgtSel = document.getElementById("targetFormat");
    const tmp = srcSel.value;
    srcSel.value = tgtSel.value;
    tgtSel.value = tmp;
    updateLabels();
}

function loadSample() {
    const fmt = document.getElementById("sourceFormat").value;
    if (SAMPLES[fmt]) {
        sourceEditor.setValue(SAMPLES[fmt]);
    } else {
        sourceEditor.setValue("// No sample available for this format");
    }
}

async function doConvert() {
    const btn = document.getElementById("convertBtn");
    btn.disabled = true;
    btn.innerHTML = "Converting...";

    const sourceFormat = document.getElementById("sourceFormat").value;
    const targetFormat = document.getElementById("targetFormat").value;
    const sourceRule = sourceEditor.getValue();
    const autoTag = document.getElementById("autoTag").checked;

    const backends = [];
    document.querySelectorAll(".backend-check input[type=checkbox]").forEach((cb) => {
        if (cb.checked && cb.value) backends.push(cb.value);
    });

    try {
        const resp = await fetch("/api/convert", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                source_format: sourceFormat,
                target_format: targetFormat,
                source_rule: sourceRule,
                backends: backends,
                auto_tag: autoTag,
            }),
        });

        const data = await resp.json();

        if (!data.success) {
            targetEditor.setValue(`// Error: ${data.error}`);
            hideResults();
            return;
        }

        targetEditor.setValue(data.converted_rule || "// No output");
        showResults(data);
    } catch (err) {
        targetEditor.setValue(`// Request failed: ${err.message}`);
        hideResults();
    } finally {
        btn.disabled = false;
        btn.innerHTML = `<svg width="16" height="16" viewBox="0 0 16 16" fill="none"><path d="M2 8H14M10 4L14 8L10 12" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg> Convert`;
    }
}

function showResults(data) {
    const section = document.getElementById("resultsSection");
    section.style.display = "flex";

    // Warnings
    const wp = document.getElementById("warningsPanel");
    const wl = document.getElementById("warningsList");
    if (data.warnings && data.warnings.length > 0) {
        wl.innerHTML = data.warnings.map((w) => `<li>${escapeHtml(w)}</li>`).join("");
        wp.style.display = "block";
    } else {
        wp.style.display = "none";
    }

    // Validation
    const vp = document.getElementById("validationPanel");
    const vl = document.getElementById("validationList");
    if (data.validation_errors && data.validation_errors.length > 0) {
        vl.innerHTML = data.validation_errors.map((e) => `<li>${escapeHtml(e)}</li>`).join("");
        vp.className = "info-panel validation";
        vp.querySelector("h3").textContent = "Sigma Validation — Issues Found";
        vp.style.display = "block";
    } else if (data.target_format === "sigma") {
        vl.innerHTML = "<li>All checks passed</li>";
        vp.className = "info-panel validation valid";
        vp.querySelector("h3").textContent = "Sigma Validation — Passed";
        vp.style.display = "block";
    } else {
        vp.style.display = "none";
    }

    // ATT&CK tags
    const ap = document.getElementById("attackPanel");
    const at = document.getElementById("attackTags");
    if (data.attack_tags && data.attack_tags.length > 0) {
        at.innerHTML = data.attack_tags
            .map(
                (t) =>
                    `<span class="attack-tag"><span class="tid">${escapeHtml(t.technique_id)}</span> ${escapeHtml(t.technique_name)} <span class="confidence">${Math.round(t.confidence * 100)}%</span></span>`
            )
            .join("");
        ap.style.display = "block";
    } else {
        ap.style.display = "none";
    }

    // Backend queries
    const bp = document.getElementById("backendPanel");
    const tabs = document.getElementById("backendTabs");
    const content = document.getElementById("backendContent");

    if (data.backend_queries && Object.keys(data.backend_queries).length > 0) {
        const entries = Object.entries(data.backend_queries);
        tabs.innerHTML = entries
            .map(
                ([id], i) =>
                    `<button class="backend-tab${i === 0 ? " active" : ""}" data-backend="${id}">${id.charAt(0).toUpperCase() + id.slice(1)}</button>`
            )
            .join("");

        content.innerHTML = `<pre>${escapeHtml(entries[0][1])}</pre>`;

        tabs.querySelectorAll(".backend-tab").forEach((tab) => {
            tab.addEventListener("click", () => {
                tabs.querySelectorAll(".backend-tab").forEach((t) => t.classList.remove("active"));
                tab.classList.add("active");
                const query = data.backend_queries[tab.dataset.backend] || "// Not available";
                content.innerHTML = `<pre>${escapeHtml(query)}</pre>`;
            });
        });

        bp.style.display = "block";
    } else {
        bp.style.display = "none";
    }
}

function hideResults() {
    document.getElementById("resultsSection").style.display = "none";
}

function copyResult() {
    const text = targetEditor.getValue();
    navigator.clipboard.writeText(text).then(
        () => {
            const btn = document.getElementById("copyResultBtn");
            btn.textContent = "Copied!";
            setTimeout(() => (btn.textContent = "Copy"), 1500);
        },
        () => alert("Copy failed")
    );
}

function downloadResult() {
    const text = targetEditor.getValue();
    const tgt = document.getElementById("targetFormat").value;
    const ext = { sigma: ".yml", yara: ".yar", suricata: ".rules" }[tgt] || ".txt";
    const blob = new Blob([text], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `sigmaforge_output${ext}`;
    a.click();
    URL.revokeObjectURL(a.href);
}

function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}
