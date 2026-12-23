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

  // "Explain like I'm a beginner" toggle (persisted in localStorage, re-applied after HTMX swaps)
  function applyBeginnerMode(enabled) {
    document.querySelectorAll(".js-beginner-box").forEach((el) => {
      el.classList.toggle("hidden", !enabled);
    });
    document.querySelectorAll(".js-beginner-toggle").forEach((cb) => {
      cb.checked = enabled;
    });
  }
  const savedBeginner = localStorage.getItem("pipeguard_beginner") === "1";
  applyBeginnerMode(savedBeginner);
  document.body.addEventListener("change", (ev) => {
    if (ev.target && ev.target.classList && ev.target.classList.contains("js-beginner-toggle")) {
      const enabled = Boolean(ev.target.checked);
      localStorage.setItem("pipeguard_beginner", enabled ? "1" : "0");
      applyBeginnerMode(enabled);
    }
  });
  document.body.addEventListener("htmx:afterSwap", () => {
    applyBeginnerMode(localStorage.getItem("pipeguard_beginner") === "1");
  });

  // Dismissible onboarding banner on /dashboard
  const onboarding = document.getElementById("onboarding-panel");
  const dismissOnboarding = document.getElementById("dismiss-onboarding-btn");
  if (onboarding) {
    if (localStorage.getItem("pipeguard_onboarding_dismissed") !== "1") {
      onboarding.classList.remove("hidden");
    }
    if (dismissOnboarding) {
      dismissOnboarding.addEventListener("click", () => {
        localStorage.setItem("pipeguard_onboarding_dismissed", "1");
        onboarding.classList.add("hidden");
      });
    }
  }

  // Security Academy client-side multiple-choice quiz checker (saved in localStorage)
  const quizSection = document.querySelector(".js-quiz-section");
  const quizRuleId = quizSection ? quizSection.dataset.ruleId : "";
  const quizTotal = quizSection ? Number(quizSection.dataset.total || 0) : 0;
  const quizScoreEl = quizSection ? quizSection.querySelector(".js-quiz-score") : null;
  const answeredMap = {};

  function updateQuizScore() {
    if (!quizScoreEl || quizTotal === 0) return;
    const correctCount = Object.values(answeredMap).filter(Boolean).length;
    const answeredCount = Object.keys(answeredMap).length;
    if (answeredCount > 0) {
      quizScoreEl.textContent = `Quiz score: ${correctCount} / ${quizTotal}`;
      quizScoreEl.classList.remove("hidden");
      if (quizRuleId) {
        localStorage.setItem(
          `pipeguard_quiz_${quizRuleId}`,
          JSON.stringify({ correct: correctCount, total: quizTotal })
        );
      }
    }
  }

  if (quizRuleId && quizScoreEl) {
    try {
      const saved = JSON.parse(localStorage.getItem(`pipeguard_quiz_${quizRuleId}`) || "null");
      if (saved && typeof saved.correct === "number") {
        quizScoreEl.textContent = `Last quiz: ${saved.correct} / ${saved.total}`;
        quizScoreEl.classList.remove("hidden");
      }
    } catch (_err) {
      // Ignore invalid localStorage state
    }
  }

  document.querySelectorAll(".js-quiz-question").forEach((card, qIndex) => {
    const correctIdx = Number(card.dataset.correct);
    const explanation = card.dataset.explanation || "";
    const feedback = card.querySelector(".js-quiz-feedback");
    card.querySelectorAll(".js-quiz-opt").forEach((btn) => {
      btn.addEventListener("click", () => {
        const chosen = Number(btn.dataset.optionIndex);
        const isCorrect = chosen === correctIdx;
        answeredMap[qIndex] = isCorrect;
        card.querySelectorAll(".js-quiz-opt").forEach((b) => {
          b.classList.remove("border-emerald-500", "bg-emerald-500/15", "border-rose-500", "bg-rose-500/15");
        });
        if (isCorrect) {
          btn.classList.add("border-emerald-500", "bg-emerald-500/15");
          if (feedback) {
            feedback.textContent = "Correct! " + explanation;
            feedback.className = "js-quiz-feedback text-xs rounded-lg p-2.5 bg-emerald-500/10 border border-emerald-500/30 text-emerald-200";
          }
        } else {
          btn.classList.add("border-rose-500", "bg-rose-500/15");
          if (feedback) {
            feedback.textContent = "Not quite — try again. " + explanation;
            feedback.className = "js-quiz-feedback text-xs rounded-lg p-2.5 bg-rose-500/10 border border-rose-500/30 text-rose-200";
          }
        }
        updateQuizScore();
      });
    });
  });
});
