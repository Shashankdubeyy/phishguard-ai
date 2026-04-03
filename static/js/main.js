const inputEl = document.getElementById("phish-input");
const inputSingleEl = document.getElementById("phish-input-single");
const inputLabelEl = document.getElementById("phish-input-label");
const inputTypeEl = document.getElementById("input-type");
const analyzeBtn = document.getElementById("analyze-btn");
const resultPanel = document.getElementById("result-panel");
const verdictText = document.getElementById("verdict-text");
const reasonsList = document.getElementById("reasons-list");
const riskPill = document.getElementById("risk-pill");
const resultIcon = document.getElementById("result-icon");
const generateEmailBtn = document.getElementById("generate-email-btn");
const riskMeterFillEl = document.getElementById("risk-meter-fill");
const riskMeterValueEl = document.getElementById("risk-meter-value");
const topFactorsListEl = document.getElementById("top-factors-list");

const genSubjectEl = document.getElementById("gen-subject");
const genSenderEl = document.getElementById("gen-sender");
const genBodyEl = document.getElementById("gen-body");
const genLinkEl = document.getElementById("gen-link");

const metricTotalEl = document.getElementById("metric-total");
const metricDetectionRateEl = document.getElementById("metric-detection-rate");
const metricAvgRiskEl = document.getElementById("metric-avg-risk");
const channelChartEl = document.getElementById("channel-chart");
const severityChartEl = document.getElementById("severity-chart");
const resultsPlaceholderEl = document.getElementById("results-placeholder");
const resultsSectionEl = document.getElementById("results");
const activityListEl = document.getElementById("activity-list");
const lastScanTimeEl = document.getElementById("last-scan-time");
const typeTipEl = document.getElementById("type-tip");
const selectedTypeEl = document.getElementById("selected-type");
const intelDomainsListEl = document.getElementById("intel-domains-list");
const intelPhrasesListEl = document.getElementById("intel-phrases-list");
const intelMatchPanelEl = document.getElementById("intel-match-panel");
const intelMatchListEl = document.getElementById("intel-match-list");
const resultSkeletonEl = document.getElementById("result-skeleton");
const navSectionLinks = Array.from(document.querySelectorAll('.nav-links a[href^="#"]'));
let channelChart;
let severityChart;

function initCharts() {
  if (typeof Chart === "undefined") return;

  if (channelChartEl) {
    channelChart = new Chart(channelChartEl, {
      type: "pie",
      data: {
        labels: ["Email", "URL", "SMS", "Phone"],
        datasets: [
          {
            data: [0, 0, 0, 0],
            backgroundColor: ["#3b82f6", "#06b6d4", "#8b5cf6", "#14b8a6"],
            borderColor: "#0f172a",
            borderWidth: 2,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: {
            labels: { color: "#cbd5e1", boxWidth: 10, boxHeight: 10, usePointStyle: true },
          },
        },
      },
    });
  }

  if (severityChartEl) {
    severityChart = new Chart(severityChartEl, {
      type: "bar",
      data: {
        labels: ["Low", "Medium", "High", "Critical"],
        datasets: [
          {
            data: [0, 0, 0, 0],
            backgroundColor: ["#22c55e", "#f59e0b", "#f97316", "#ef4444"],
            borderRadius: 6,
            maxBarThickness: 34,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: {
          x: {
            ticks: { color: "#94a3b8" },
            grid: { display: false },
          },
          y: {
            beginAtZero: true,
            ticks: { precision: 0, color: "#94a3b8" },
            grid: { color: "rgba(71, 85, 105, 0.35)" },
          },
        },
        plugins: {
          legend: { display: false },
        },
      },
    });
  }
}

function setLoading(isLoading) {
  if (isLoading) {
    analyzeBtn.classList.add("loading");
    analyzeBtn.disabled = true;
    if (resultPanel) {
      resultPanel.classList.remove("hidden");
      resultPanel.classList.add("visible", "analyzing");
    }
    if (resultSkeletonEl) {
      resultSkeletonEl.classList.remove("hidden");
    }
  } else {
    analyzeBtn.classList.remove("loading");
    analyzeBtn.disabled = false;
    if (resultPanel) {
      resultPanel.classList.remove("analyzing");
    }
    if (resultSkeletonEl) {
      resultSkeletonEl.classList.add("hidden");
    }
  }
}

const SUSPICIOUS_WORDS = ["urgent", "verify", "account", "password", "bank"];
const INPUT_TYPE_TIPS = {
  email: "Tip: Email mode checks suspicious language and embedded phishing link patterns.",
  url: "Tip: URL mode prioritizes link structure, suspicious TLDs, and insecure protocols.",
  sms: "Tip: SMS mode highlights urgency language and smishing-style link behavior.",
  phone: "Tip: Phone mode reviews caller-pattern cues and suspicious number formatting.",
};
const INPUT_TYPE_CONFIG = {
  email: {
    mode: "textarea",
    label: "Enter Email Content",
    placeholder:
      "Example:\nDear user, your account will be locked in 24 hours. Please verify your login details at https://secure-login.example.com",
  },
  url: {
    mode: "single",
    label: "Enter URL",
    placeholder: "https://secure-login.example.com/account-review",
    inputType: "url",
  },
  sms: {
    mode: "textarea",
    label: "Enter SMS Message",
    placeholder:
      "Example:\nURGENT: Your account was flagged. Verify now at http://secure-login.xyz",
  },
  phone: {
    mode: "single",
    label: "Enter Phone Number",
    placeholder: "Example: 9876543210",
    inputType: "tel",
  },
};

function getActiveInputElement() {
  if (!inputTypeEl) return inputEl;
  const selectedType = inputTypeEl.value || "email";
  const config = INPUT_TYPE_CONFIG[selectedType] || INPUT_TYPE_CONFIG.email;
  return config.mode === "single" ? inputSingleEl : inputEl;
}

function setInputMode() {
  if (!inputTypeEl || !inputEl || !inputSingleEl || !inputLabelEl) return;
  const selectedType = inputTypeEl.value || "email";
  const config = INPUT_TYPE_CONFIG[selectedType] || INPUT_TYPE_CONFIG.email;

  inputLabelEl.textContent = config.label;
  inputEl.placeholder = config.placeholder;
  inputSingleEl.placeholder = config.placeholder;
  inputSingleEl.type = config.inputType || "text";

  if (config.mode === "single") {
    inputSingleEl.value = inputEl.value.trim();
    inputEl.classList.add("hidden");
    inputSingleEl.classList.remove("hidden");
    inputLabelEl.htmlFor = "phish-input-single";
    inputSingleEl.focus();
  } else {
    inputEl.value = inputSingleEl.value.trim();
    inputSingleEl.classList.add("hidden");
    inputEl.classList.remove("hidden");
    inputLabelEl.htmlFor = "phish-input";
    inputEl.focus();
  }
}

function validateInputByType(value, type) {
  if (type === "phone") {
    if (!/^\d+$/.test(value)) {
      return "Phone number should contain digits only.";
    }
    if (value.length < 7) {
      return "Phone number looks too short. Please re-check it.";
    }
  }

  if (type === "url") {
    const hasProtocol = /^https?:\/\//i.test(value);
    const hasDomain = /\.[a-z]{2,}/i.test(value);
    if (!hasProtocol || !hasDomain) {
      return "Enter a valid URL starting with http:// or https://";
    }
  }

  return "";
}

function highlightSuspicious(text) {
  let result = text;
  SUSPICIOUS_WORDS.forEach((word) => {
    const regex = new RegExp(`\\b(${word})\\b`, "gi");
    result = result.replace(
      regex,
      '<span class="highlight-suspicious">$1</span>'
    );
  });
  return result;
}

function generateRandomPhishingEmail() {
  const subjects = [
    "URGENT: Verify your account now",
    "Important notice about your bank account",
    "Password reset required immediately",
    "Unusual sign-in attempt detected",
    "Final warning: account suspension",
  ];

  const senders = [
    "security@bank-update.xyz",
    "no-reply@account-verify.tk",
    "support@secure-login-center.com",
    "alerts@billing-security.net",
  ];

  const links = [
    "http://secure-login.verify-account.xyz/update",
    "http://online-banking.account-check.tk/login",
    "http://password-reset.secure-center.com/verify",
    "http://account-verify.billing-support.net/confirm",
  ];

  const bodies = [
    `Dear customer,\n\nWe have detected unusual activity on your ${"account"}.\nTo ${"verify"} your identity and avoid ${"account"} suspension, please login and update your ${"password"} immediately using the secure link below:\n\n{link}\n\nFailure to act within 24 hours may result in temporary ${"account"} lock.\n\nThank you,\nSecurity ${"bank"} Team`,
    `Hello,\n\nYour ${"bank"} has noticed a problem with your online ${"account"}.\nFor your security, you must ${"verify"} your details and reset your ${"password"}.\nClick the link below and follow the steps:\n\n{link}\n\nThis is an ${"urgent"} security notification. Ignoring this message could lead to restricted access.\n\nBest regards,\n${"account"} Review Department`,
    `Dear user,\n\nYour ${"account"} information appears to be out of date.\nYou are required to ${"verify"} your billing information and confirm your ${"password"}.\nUse the following link to continue:\n\n{link}\n\nIf we do not hear from you within 12 hours, your ${"account"} with our ${"bank"} may be suspended.`,
  ];

  function pick(arr) {
    return arr[Math.floor(Math.random() * arr.length)];
  }

  const subject = pick(subjects);
  const sender = pick(senders);
  const link = pick(links);
  const bodyTemplate = pick(bodies);
  const body = bodyTemplate.replace("{link}", link);

  genSubjectEl.innerHTML = highlightSuspicious(subject);
  genSenderEl.textContent = sender;
  genBodyEl.innerHTML = highlightSuspicious(body);
  genLinkEl.innerHTML = `<span class="generator-link">${link}</span>`;
  genSubjectEl.classList.remove("muted");
  genBodyEl.classList.remove("muted");
  genLinkEl.classList.remove("muted");
}

async function refreshAnalytics() {
  if (!metricTotalEl || !metricDetectionRateEl || !metricAvgRiskEl) return;

  try {
    const res = await fetch("/stats");
    if (!res.ok) return;
    const data = await res.json();

    const total = data.total_scans || 0;
    const detectionRate = data.detection_rate || 0;
    const avgRiskScore = data.avg_risk_score || 0;

    metricTotalEl.textContent = total;
    metricDetectionRateEl.textContent = `${detectionRate}%`;
    metricAvgRiskEl.textContent = avgRiskScore;

    if (channelChart) {
      const channels = data.channel_distribution || {};
      channelChart.data.datasets[0].data = [
        channels.email || 0,
        channels.url || 0,
        channels.sms || 0,
        channels.phone || 0,
      ];
      channelChart.update();
    }

    if (severityChart) {
      const severities = data.severity_counts || {};
      severityChart.data.datasets[0].data = [
        severities.Low || 0,
        severities.Medium || 0,
        severities.High || 0,
        severities.Critical || 0,
      ];
      severityChart.update();
    }
  } catch (_err) {
    // Analytics are non-critical; fail silently.
  }
}

function truncateInput(value, max = 90) {
  if (!value) return "-";
  const cleaned = value.replace(/\s+/g, " ").trim();
  if (cleaned.length <= max) return cleaned;
  return `${cleaned.slice(0, max)}...`;
}

function formatTimestamp(isoTime) {
  if (!isoTime) return "-";
  const date = new Date(isoTime);
  if (Number.isNaN(date.getTime())) return "-";
  return date.toLocaleString();
}

async function refreshHistory() {
  if (!activityListEl) return;
  try {
    const res = await fetch("/history");
    if (!res.ok) return;
    const data = await res.json();
    const items = data.items || [];

    if (!items.length) {
      activityListEl.innerHTML = '<p class="activity-empty">No scans yet.</p>';
      return;
    }

    activityListEl.innerHTML = items
      .map((item) => {
        const severity = item.severity || "Low";
        const severityClass = `severity-badge severity-${severity.toLowerCase()}`;
        const scanType = (item.type || "email").toUpperCase();
        return `
          <div class="activity-row">
            <span class="activity-time">${formatTimestamp(item.timestamp)}</span>
            <span class="activity-type">${scanType}</span>
            <span class="${severityClass}">${severity}</span>
            <span class="activity-input" title="${truncateInput(item.input, 160)}">${truncateInput(item.input)}</span>
          </div>
        `;
      })
      .join("");
  } catch (_err) {
    // Non-critical UI section.
  }
}

function setRiskLabel(label, severity = "") {
  riskPill.classList.remove("risk-low", "risk-medium", "risk-high", "risk-critical");
  resultIcon.classList.remove("result-icon-low", "result-icon-medium", "result-icon-high");
  resultPanel.classList.remove("result-glow-low", "result-glow-medium", "result-glow-high");

  if (severity === "Critical") {
    riskPill.textContent = "Critical risk";
    riskPill.classList.add("risk-critical");
    resultIcon.textContent = "⛔";
    resultIcon.classList.add("result-icon-high");
    resultPanel.classList.add("result-glow-high");
  } else if (label === "high") {
    riskPill.textContent = "High risk";
    riskPill.classList.add("risk-high");
    resultIcon.textContent = "⚠️";
    resultIcon.classList.add("result-icon-high");
    resultPanel.classList.add("result-glow-high");
  } else if (label === "medium") {
    riskPill.textContent = "Medium risk";
    riskPill.classList.add("risk-medium");
    resultIcon.textContent = "!";
    resultIcon.classList.add("result-icon-medium");
    resultPanel.classList.add("result-glow-medium");
  } else if (label === "low") {
    riskPill.textContent = "Low risk";
    riskPill.classList.add("risk-low");
    resultIcon.textContent = "✅";
    resultIcon.classList.add("result-icon-low");
    resultPanel.classList.add("result-glow-low");
  } else {
    riskPill.textContent = "No signal";
    riskPill.classList.add("risk-low");
    resultIcon.textContent = "✅";
    resultIcon.classList.add("result-icon-low");
    resultPanel.classList.add("result-glow-low");
  }
}

function setRiskMeter(score) {
  if (!riskMeterFillEl || !riskMeterValueEl) return;
  const clamped = Math.max(0, Math.min(Number(score) || 0, 100));
  riskMeterFillEl.style.width = `${clamped}%`;
  riskMeterValueEl.textContent = `${clamped} / 100`;
}

function setTopFactors(factors) {
  if (!topFactorsListEl) return;
  const list = Array.isArray(factors) ? factors.slice(0, 3) : [];
  topFactorsListEl.innerHTML = "";
  if (!list.length) {
    const li = document.createElement("li");
    li.textContent = "No dominant risk drivers identified.";
    topFactorsListEl.appendChild(li);
    return;
  }
  list.forEach((factor) => {
    const li = document.createElement("li");
    li.textContent = factor;
    topFactorsListEl.appendChild(li);
  });
}

function setIntelMatches(intelMatches) {
  if (!intelMatchPanelEl || !intelMatchListEl) return;

  const domains = intelMatches?.domains || [];
  const phrases = intelMatches?.phrases || [];
  const lines = [
    ...domains.map((domain) => `Domain match: ${domain}`),
    ...phrases.map((phrase) => `Phrase match: ${phrase}`),
  ];

  intelMatchListEl.innerHTML = "";
  if (!lines.length) {
    intelMatchPanelEl.classList.add("hidden");
    return;
  }

  lines.forEach((line) => {
    const li = document.createElement("li");
    li.textContent = line;
    intelMatchListEl.appendChild(li);
  });
  intelMatchPanelEl.classList.remove("hidden");
}

async function refreshThreatIntel() {
  if (!intelDomainsListEl || !intelPhrasesListEl) return;
  try {
    const res = await fetch("/threat-intel");
    if (!res.ok) return;
    const data = await res.json();
    const domains = data.suspicious_domains || [];
    const phrases = data.scam_phrases || [];

    intelDomainsListEl.innerHTML = domains.length
      ? domains.map((domain) => `<li>${domain}</li>`).join("")
      : "<li>No domain intel available.</li>";
    intelPhrasesListEl.innerHTML = phrases.length
      ? phrases.map((phrase) => `<li>${phrase}</li>`).join("")
      : "<li>No phrase intel available.</li>";
  } catch (_err) {
    intelDomainsListEl.innerHTML = "<li>Unable to load demo feed.</li>";
    intelPhrasesListEl.innerHTML = "<li>Unable to load demo feed.</li>";
  }
}

async function handleAnalyze() {
  const activeInputEl = getActiveInputElement();
  const value = (activeInputEl?.value || "").trim();
  const selectedType = inputTypeEl ? inputTypeEl.value : "email";

  if (!value) {
    activeInputEl.focus();
    activeInputEl.classList.add("shake");
    setTimeout(() => activeInputEl.classList.remove("shake"), 320);
    return;
  }

  const validationMessage = validateInputByType(value, selectedType);
  if (validationMessage) {
    activeInputEl.focus();
    activeInputEl.classList.add("shake");
    setTimeout(() => activeInputEl.classList.remove("shake"), 320);
    verdictText.textContent = validationMessage;
    reasonsList.innerHTML = "";
    const li = document.createElement("li");
    li.textContent = "Please fix input format and analyze again.";
    reasonsList.appendChild(li);
    resultPanel.classList.remove("hidden");
    resultPanel.classList.add("visible");
    if (resultsPlaceholderEl) {
      resultsPlaceholderEl.classList.add("hidden");
    }
    return;
  }

  setLoading(true);
  verdictText.textContent = "Analyzing input...";

  try {
    const response = await fetch("/analyze", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ input: value, type: selectedType }),
    });

    if (!response.ok) {
      throw new Error("Network response was not ok");
    }

    const data = await response.json();

    verdictText.textContent = data.verdict || "Analysis complete";
    setRiskLabel(data.label, data.severity);
    setRiskMeter(data.risk_score ?? data.confidence ?? 0);
    setTopFactors(data.top_factors || []);
    setIntelMatches(data.intel_matches || {});
    if (selectedTypeEl) {
      const displayType = (data.input_type || selectedType || "email").toUpperCase();
      selectedTypeEl.textContent = `Analyzed as: ${displayType}`;
    }

    reasonsList.innerHTML = "";
    (data.reasons || []).forEach((reason) => {
      const li = document.createElement("li");
      li.textContent = reason;
      reasonsList.appendChild(li);
    });

    resultPanel.classList.remove("hidden");

    // trigger animation
    void resultPanel.offsetWidth; // reflow
    resultPanel.classList.add("visible");
    if (resultsPlaceholderEl) {
      resultsPlaceholderEl.classList.add("hidden");
    }
    if (resultsSectionEl) {
      resultsSectionEl.scrollIntoView({ behavior: "smooth", block: "start" });
    }
    if (lastScanTimeEl) {
      lastScanTimeEl.textContent = new Date().toLocaleTimeString();
    }
  } catch (err) {
    verdictText.textContent = "Unable to analyze. Please try again.";
    setRiskLabel("medium");
    setRiskMeter(0);
    setTopFactors([]);
    setIntelMatches({});
    reasonsList.innerHTML = "";
    const li = document.createElement("li");
    li.textContent = "There was a problem reaching the analysis service.";
    reasonsList.appendChild(li);
    resultPanel.classList.remove("hidden");
    resultPanel.classList.add("visible");
    if (resultsPlaceholderEl) {
      resultsPlaceholderEl.classList.add("hidden");
    }
    if (resultsSectionEl) {
      resultsSectionEl.scrollIntoView({ behavior: "smooth", block: "start" });
    }
    if (lastScanTimeEl) {
      lastScanTimeEl.textContent = new Date().toLocaleTimeString();
    }
  } finally {
    setLoading(false);
    refreshAnalytics();
    refreshHistory();
  }
}

analyzeBtn.addEventListener("click", handleAnalyze);

[inputEl, inputSingleEl].forEach((el) => {
  if (!el) return;
  el.addEventListener("keydown", (event) => {
    if (event.key === "Enter" && (event.metaKey || event.ctrlKey)) {
      event.preventDefault();
      handleAnalyze();
    }
  });
});

if (inputSingleEl) {
  inputSingleEl.addEventListener("input", () => {
    const selectedType = inputTypeEl ? inputTypeEl.value : "email";
    if (selectedType === "phone") {
      inputSingleEl.value = inputSingleEl.value.replace(/\D+/g, "");
    }
  });
}

if (generateEmailBtn) {
  generateEmailBtn.addEventListener("click", generateRandomPhishingEmail);
}

if (inputTypeEl && typeTipEl) {
  const updateTip = () => {
    const value = inputTypeEl.value || "email";
    typeTipEl.textContent = INPUT_TYPE_TIPS[value] || INPUT_TYPE_TIPS.email;
    setInputMode();
  };
  inputTypeEl.addEventListener("change", updateTip);
  updateTip();
}

function initScrollAnimations() {
  const selectors = [
    ".section",
    ".section-heading",
    ".card",
    ".analytics-panel",
    ".how-card",
    ".application-card",
    ".site-footer-inner",
  ];

  const targets = document.querySelectorAll(selectors.join(", "));
  if (!targets.length) return;

  targets.forEach((el) => el.classList.add("reveal-on-scroll"));

  if (!("IntersectionObserver" in window)) {
    targets.forEach((el) => el.classList.add("is-visible"));
    return;
  }

  const observer = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-visible");
          observer.unobserve(entry.target);
        }
      });
    },
    { threshold: 0.12, rootMargin: "0px 0px -8% 0px" }
  );

  targets.forEach((el) => observer.observe(el));
}

function initNavActiveState() {
  if (!navSectionLinks.length || !("IntersectionObserver" in window)) return;

  const sectionMap = new Map();
  navSectionLinks.forEach((link) => {
    const target = document.querySelector(link.getAttribute("href"));
    if (target) sectionMap.set(target, link);
  });

  if (!sectionMap.size) return;

  const activate = (activeLink) => {
    navSectionLinks.forEach((link) => link.classList.remove("is-active"));
    if (activeLink) activeLink.classList.add("is-active");
  };

  const observer = new IntersectionObserver(
    (entries) => {
      const visible = entries
        .filter((entry) => entry.isIntersecting)
        .sort((a, b) => b.intersectionRatio - a.intersectionRatio);
      if (!visible.length) return;
      const best = visible[0].target;
      activate(sectionMap.get(best));
    },
    { threshold: 0.35, rootMargin: "-10% 0px -55% 0px" }
  );

  sectionMap.forEach((_link, sectionEl) => observer.observe(sectionEl));
}

// Initial analytics load
initCharts();
refreshAnalytics();
refreshHistory();
refreshThreatIntel();
initScrollAnimations();
initNavActiveState();

