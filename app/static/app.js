// PipeGuard client helpers: HTMX CSRF header injection, mobile menu, Chart.js, Mermaid, print

document.addEventListener("DOMContentLoaded", () => {
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

  document.body.addEventListener("htmx:configRequest", (event) => {
    if (csrfToken) {
      event.detail.headers["X-CSRF-Token"] = csrfToken;
    }
  });

  // Mobile nav toggle
  const menuBtn = document.getElementById("mobile-menu-btn");
  const mobileMenu = document.getElementById("mobile-menu");
  if (menuBtn && mobileMenu) {
    menuBtn.addEventListener("click", () => {
      const isHidden = mobileMenu.classList.toggle("hidden");
      menuBtn.setAttribute("aria-expanded", String(!isHidden));
    });
  }

  // Generic loading state for connect forms / action forms
  document.querySelectorAll(".js-loading-form").forEach((form) => {
    form.addEventListener("submit", () => {
      const btn = form.querySelector('button[type="submit"]');
      if (!btn) return;
      btn.setAttribute("disabled", "disabled");
      btn.classList.add("opacity-70", "cursor-not-allowed");
      const spinner = btn.querySelector(".js-btn-spinner");
      if (spinner) {
        spinner.classList.remove("hidden");
      }
      const label = btn.querySelector(".js-btn-label");
      if (label && label.dataset.loadingText) {
        label.dataset.originalText = label.textContent || "";
        label.textContent = label.dataset.loadingText;
      }
    });
  });

  // Example repo quick-fill buttons on /demo
  const demoInput = document.getElementById("demo-repo-url");
  document.querySelectorAll(".js-fill-repo").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (demoInput && btn.dataset.repoUrl) {
        demoInput.value = btn.dataset.repoUrl;
        demoInput.focus();
      }
    });
  });

  // Demo scan form loading state
  const demoForm = document.getElementById("demo-scan-form");
  const demoSpinner = document.getElementById("demo-spinner");
  const demoBtn = document.getElementById("demo-submit-btn");
  if (demoForm && demoSpinner && demoBtn) {
    demoForm.addEventListener("submit", () => {
      demoSpinner.classList.remove("hidden");
      demoSpinner.classList.add("inline-flex");
      demoBtn.setAttribute("disabled", "disabled");
      demoBtn.classList.add("opacity-60", "cursor-not-allowed");
    });
  }

  // Reset button loading states when returning via browser back/forward cache
  window.addEventListener("pageshow", () => {
    document.querySelectorAll(".js-loading-form button[type='submit']").forEach((btn) => {
      btn.removeAttribute("disabled");
      btn.classList.remove("opacity-70", "cursor-not-allowed");
      const spinner = btn.querySelector(".js-btn-spinner");
      if (spinner) spinner.classList.add("hidden");
      const label = btn.querySelector(".js-btn-label");
      if (label && label.dataset.originalText) {
        label.textContent = label.dataset.originalText;
      }
    });
    if (demoBtn && demoSpinner) {
      demoBtn.removeAttribute("disabled");
      demoBtn.classList.remove("opacity-60", "cursor-not-allowed");
      demoSpinner.classList.add("hidden");
      demoSpinner.classList.remove("inline-flex");
    }
  });

  // Print report button
  const printBtn = document.getElementById("print-report-btn");
  if (printBtn) {
    printBtn.addEventListener("click", () => window.print());
  }

  // Chart.js score trend chart
  const chartCanvas = document.getElementById("scoreTrendChart");
  if (chartCanvas && typeof Chart !== "undefined") {
    const labels = JSON.parse(chartCanvas.dataset.labels || "[]");
    const scores = JSON.parse(chartCanvas.dataset.scores || "[]");
    if (labels.length > 0) {
      new Chart(chartCanvas.getContext("2d"), {
        type: "line",
        data: {
          labels,
          datasets: [
            {
              label: "Security Score",
              data: scores,
              borderColor: "#22d3ee",
              backgroundColor: "rgba(34, 211, 238, 0.14)",
              borderWidth: 2.5,
              tension: 0.3,
              fill: true,
              pointBackgroundColor: "#10b981",
              pointBorderColor: "#060b16",
              pointRadius: 4,
              pointHoverRadius: 6,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          scales: {
            y: {
              min: 0,
              max: 100,
              grid: { color: "rgba(148, 163, 184, 0.12)" },
              ticks: { color: "#94a3b8" },
            },
            x: {
              grid: { display: false },
              ticks: { color: "#94a3b8" },
            },
          },
          plugins: {
            legend: { display: false },
          },
        },
      });
    }
  }

  // Mermaid diagram initialization on /how-it-works
  if (typeof mermaid !== "undefined") {
    mermaid.initialize({
      startOnLoad: false,
      theme: "dark",
      securityLevel: "strict",
    });
    mermaid
      .run({ querySelector: ".mermaid" })
      .catch(() => {})
      .finally(() => {
        document.querySelectorAll(".mermaid-loading").forEach((el) => el.remove());
      });
  }
});
