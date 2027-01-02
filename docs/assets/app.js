(function () {
  // 1. Theme toggle
  const root = document.documentElement;
  const themeBtn = document.getElementById("theme-toggle");
  const savedTheme = localStorage.getItem("confcloak-theme") || "dark";
  root.setAttribute("data-theme", savedTheme);
  if (themeBtn) {
    themeBtn.textContent = savedTheme === "dark" ? "Light" : "Dark";
    themeBtn.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      localStorage.setItem("confcloak-theme", next);
      themeBtn.textContent = next === "dark" ? "Light" : "Dark";
    });
  }

  // 2. Mobile menu toggle
  const menuBtn = document.getElementById("menu-toggle");
  const sidebar = document.getElementById("sidebar");
  if (menuBtn && sidebar) {
    menuBtn.addEventListener("click", () => sidebar.classList.toggle("open"));
  }

  // 3. Synchronised OS Tabs (Windows / Linux / macOS)
  const savedOs = localStorage.getItem("confcloak-os") || "windows";
  function selectOs(os) {
    localStorage.setItem("confcloak-os", os);
    document.querySelectorAll(".os-tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.os === os);
    });
    document.querySelectorAll(".os-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.dataset.os === os);
    });
  }
  document.querySelectorAll(".os-tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => selectOs(btn.dataset.os));
  });
  if (document.querySelector(".os-tab-btn")) {
    selectOs(savedOs);
  }

  // 4. Copy-to-clipboard buttons
  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const wrap = btn.closest(".code-wrap");
      const code = wrap ? wrap.querySelector("pre code") : null;
      if (!code) return;
      try {
        await navigator.clipboard.writeText(code.innerText);
        const orig = btn.textContent;
        btn.textContent = "Copied!";
        btn.classList.add("copied");
        setTimeout(() => {
          btn.textContent = orig;
          btn.classList.remove("copied");
        }, 1600);
      } catch {
        btn.textContent = "Failed";
      }
    });
  });

  // 5. Image Lightbox (click to zoom)
  const lightbox = document.createElement("div");
  lightbox.className = "lightbox-backdrop";
  lightbox.innerHTML = '<img alt="Zoomed diagram">';
  document.body.appendChild(lightbox);
  const lightboxImg = lightbox.querySelector("img");
  document.querySelectorAll(".figure img").forEach((img) => {
    img.addEventListener("click", () => {
      lightboxImg.src = img.src;
      lightboxImg.alt = img.alt;
      lightbox.classList.add("open");
    });
  });
  lightbox.addEventListener("click", () => lightbox.classList.remove("open"));

  // 6. Search Modal (Ctrl+K / Cmd+K)
  const SEARCH_INDEX = [
    { title: "Overview", url: "index.html", desc: "ConfCloak overview, workflow diagram, and balanced vs max-sec profiles." },
    { title: "Getting Started (Windows, Linux, macOS)", url: "getting-started.html", desc: "Zero-to-ready setup with uv, copy-paste commands, and folder structure." },
    { title: "Why uv?", url: "getting-started.html#why-uv", desc: "Why ConfCloak recommends uv for Python 3.11+ and locked dependencies." },
    { title: "Create Multi-Project Folder Structure", url: "getting-started.html#step-3-folders", desc: "Copy-paste commands to create per-project folders on Windows, Linux, and macOS." },
    { title: "Workflow & Real Examples", url: "workflow-examples.html", desc: "Before/after FortiGate & Huawei configs, AI_CONTEXT.md, and RESTORE_REPORT.md." },
    { title: "Supported Vendors (20)", url: "workflow-examples.html#vendors", desc: "Auto-detected firewalls, routers, switches, and ADCs." },
    { title: "Multi-Project & Environments", url: "multi-project.html", desc: "Isolating vaults per client/environment, .gitignore hygiene, and OS permissions." },
    { title: "Security & Cyber Review", url: "security.html", desc: "In-depth cyber review report, Argon2id + AES-256-GCM vault, audit gate, and checklist." },
  ];

  const modalBackdrop = document.createElement("div");
  modalBackdrop.className = "modal-backdrop";
  modalBackdrop.innerHTML = `
    <div class="search-modal" role="dialog" aria-label="Search documentation">
      <input class="search-input" type="search" placeholder="Search ConfCloak docs… (Esc to close)" autocomplete="off">
      <div class="search-results"></div>
    </div>
  `;
  document.body.appendChild(modalBackdrop);
  const searchInput = modalBackdrop.querySelector(".search-input");
  const searchResults = modalBackdrop.querySelector(".search-results");

  function renderSearch(q) {
    const query = q.trim().toLowerCase();
    const hits = SEARCH_INDEX.filter(
      (item) =>
        !query ||
        item.title.toLowerCase().includes(query) ||
        item.desc.toLowerCase().includes(query)
    );
    searchResults.innerHTML = hits.length
      ? hits
          .map(
            (h) => `
          <a class="search-item" href="${h.url}">
            <div class="search-item-title">${h.title}</div>
            <div class="search-item-desc">${h.desc}</div>
          </a>`
          )
          .join("")
      : '<div style="padding:14px;color:var(--text-muted);font-size:13px;">No matching topics found.</div>';
  }

  function openSearch() {
    modalBackdrop.classList.add("open");
    searchInput.value = "";
    renderSearch("");
    setTimeout(() => searchInput.focus(), 20);
  }
  function closeSearch() {
    modalBackdrop.classList.remove("open");
  }

  const trigger = document.getElementById("search-trigger");
  if (trigger) trigger.addEventListener("click", openSearch);
  modalBackdrop.addEventListener("click", (e) => {
    if (e.target === modalBackdrop) closeSearch();
  });
  searchInput.addEventListener("input", () => renderSearch(searchInput.value));
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openSearch();
    } else if (e.key === "Escape") {
      closeSearch();
      lightbox.classList.remove("open");
    }
  });
})();
