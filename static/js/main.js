document.addEventListener("DOMContentLoaded", () => {
    const fileInput = document.getElementById("document");
    const form = document.getElementById("upload-form");
    const dock = document.getElementById("progress-dock");
    const list = document.getElementById("progress-list");

    if (fileInput) {
        fileInput.addEventListener("change", () => {
            const file = fileInput.files[0];
            if (!file) return;
            if (file.size > 10 * 1024 * 1024) {
                alert("File exceeds 10 MB limit.");
                fileInput.value = "";
            }
        });
    }

    if (form && dock && list) {
        form.addEventListener("submit", () => {
            const file = fileInput && fileInput.files[0];
            const name = file ? file.name : "Document";
            dock.classList.remove("hidden");
            list.innerHTML = `
                <div class="progress-row">
                    <div class="file-icon documents">up</div>
                    <div>
                        <strong>${name}</strong>
                        <div class="bar"><span id="bar-fill"></span></div>
                        <small class="muted">Encrypting and signing…</small>
                    </div>
                </div>`;
            let width = 8;
            const fill = document.getElementById("bar-fill");
            const timer = setInterval(() => {
                width = Math.min(width + 11, 92);
                if (fill) fill.style.width = `${width}%`;
                if (width >= 92) clearInterval(timer);
            }, 120);
        });
    }

    document.querySelectorAll(".alert").forEach((alert) => {
        setTimeout(() => {
            alert.style.transition = "opacity 0.4s";
            alert.style.opacity = "0";
            setTimeout(() => alert.remove(), 400);
        }, 5200);
    });
});
