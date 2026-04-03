from functools import wraps
from flask import Flask, render_template, request, jsonify, session, redirect, url_for, Response
from datetime import datetime, timezone
import re


app = Flask(__name__)
app.secret_key = "phishguard-dev-secret-key"


SUSPICIOUS_KEYWORDS = ["urgent", "verify", "account", "password", "bank"]
SUSPICIOUS_TLDS = [".xyz", ".tk"]
THREAT_INTEL_FEED = {
    "disclaimer": "Demo threat intelligence data for educational use only.",
    "suspicious_domains": [
        "secure-login.xyz",
        "account-verify.tk",
        "billing-alerts.xyz",
        "wallet-check.tk",
        "auth-reset-secure.xyz",
    ],
    "scam_phrases": [
        "verify your account immediately",
        "your account will be suspended",
        "unusual sign-in attempt detected",
        "click the link to avoid suspension",
        "confirm your password now",
    ],
}

# Very simple in-memory analytics (resets on restart)
ANALYTICS = {
    "total_scans": 0,
    "phishing": 0,
    "safe": 0,
    "risk_sum": 0,
    "type_counts": {
        "email": 0,
        "url": 0,
        "sms": 0,
        "phone": 0,
    },
    "severity_counts": {
        "Low": 0,
        "Medium": 0,
        "High": 0,
        "Critical": 0,
    },
}
SCAN_HISTORY = []
MAX_HISTORY = 10
# This is a basic demo, passwords are not encrypted.
USERS = [
    {
        "username": "admin",
        "email": "admin@phishguard.local",
        "password": "phishguard123",
    }
]

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def find_user_by_email(email: str):
    for user in USERS:
        if user["email"].lower() == (email or "").lower():
            return user
    return None


def login_required(view_func):
    @wraps(view_func)
    def wrapper(*args, **kwargs):
        if not session.get("logged_in"):
            return redirect(url_for("login"))
        return view_func(*args, **kwargs)

    return wrapper


def _looks_like_url(text: str) -> bool:
    lower_text = text.lower()
    if any(proto in lower_text for proto in ["http://", "https://", "www."]):
        return True
    if "." in lower_text and " " not in lower_text:
        return True
    return False


def _check_threat_intel_matches(text: str) -> dict:
    lower_text = (text or "").lower()
    matched_domains = [
        domain for domain in THREAT_INTEL_FEED["suspicious_domains"] if domain in lower_text
    ]
    matched_phrases = [
        phrase for phrase in THREAT_INTEL_FEED["scam_phrases"] if phrase in lower_text
    ]
    return {"domains": matched_domains, "phrases": matched_phrases}


def analyze_input(user_input: str) -> dict:
    """
    Heuristic-based phishing detector.
    Returns a dict with classification, confidence, and reasons.
    """
    text = (user_input or "").strip()
    lower_text = text.lower()

    reasons = []
    score = 0

    keyword_hits = 0
    url_signal_count = 0
    tld_signal_count = 0
    pattern_signal_count = 0

    if not text:
        return {
            "verdict": "AI analysis suggests no content was supplied—paste text or a URL to evaluate.",
            "label": "neutral",
            "score": 0,
            "reasons": [
                "Heuristic model confidence: 0% (no signals to aggregate).",
                "Pattern detection indicates nothing to analyze until you provide input.",
            ],
            "result": "Safe",
            "confidence": 0,
        }

    # Keyword-based signals
    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in lower_text:
            score += 2
            keyword_hits += 1
            reasons.append(
                f"Pattern detection indicates language commonly abused in phishing: "
                f"the term '{keyword}' appears in the content."
            )

    # Presence of '@' can indicate an email or obfuscated URL
    if "@" in text:
        score += 2
        pattern_signal_count += 1
        reasons.append(
            "AI analysis suggests elevated scrutiny: the '@' symbol often denotes "
            "email addresses or obfuscated URLs used to mislead recipients."
        )

    # URL-related heuristics
    if _looks_like_url(text):
        url_length = len(text)
        # URL length > 50 → suspicious
        if url_length > 50:
            score += 3
            url_signal_count += 1
            reasons.append(
                "Pattern detection indicates an unusually long URL; length can be used "
                "to hide the true destination or mimic trusted paths."
            )

        # Presence of http:// instead of https
        if "http://" in lower_text and "https://" not in lower_text:
            score += 3
            url_signal_count += 1
            pattern_signal_count += 1
            reasons.append(
                "AI analysis suggests weaker transport security: the link uses HTTP "
                "rather than HTTPS, which is atypical for legitimate login flows today."
            )

        # Suspicious TLDs
        for tld in SUSPICIOUS_TLDS:
            if lower_text.rstrip("/").endswith(tld):
                score += 3
                tld_signal_count += 1
                reasons.append(
                    f"Pattern detection indicates a top-level domain sometimes seen in "
                    f"low-trust or disposable infrastructure: '{tld}'."
                )
                break

        # Multiple dots in URL (subdomain chains, obfuscation)
        dot_count = text.count(".")
        if dot_count >= 4:
            score += 2
            url_signal_count += 1
            pattern_signal_count += 1
            reasons.append(
                "Pattern detection indicates a complex hostname (many dot segments), "
                "a pattern occasionally used to impersonate well-known brands."
            )

    intel_matches = _check_threat_intel_matches(text)
    matched_domains = intel_matches["domains"]
    matched_phrases = intel_matches["phrases"]
    if matched_domains:
        reasons.append(
            "Threat intelligence match: input contains flagged demo domains "
            f"({', '.join(matched_domains)})."
        )
    if matched_phrases:
        reasons.append(
            "Threat intelligence match: input contains known scam phrase patterns "
            f"({', '.join(matched_phrases)})."
        )

    # Map raw score to 0–100 confidence
    max_score = 14  # rough cap based on current rules
    bounded_score = min(score, max_score)
    confidence = int(round((bounded_score / max_score) * 100))

    # Weighted risk scoring engine (0-100)
    keyword_score = int(round((keyword_hits / max(1, len(SUSPICIOUS_KEYWORDS))) * 100))
    url_score = int(round((url_signal_count / 3) * 100)) if url_signal_count else 0
    tld_score = 100 if tld_signal_count > 0 else 0
    pattern_score = int(round((pattern_signal_count / 3) * 100)) if pattern_signal_count else 0

    feature_weights = {
        "keyword_score": 0.35,
        "url_score": 0.25,
        "tld_score": 0.20,
        "pattern_score": 0.20,
    }
    feature_scores = {
        "keyword_score": max(0, min(keyword_score, 100)),
        "url_score": max(0, min(url_score, 100)),
        "tld_score": max(0, min(tld_score, 100)),
        "pattern_score": max(0, min(pattern_score, 100)),
    }

    weighted_contributions = {
        key: feature_scores[key] * feature_weights[key] for key in feature_scores
    }
    risk_score = int(round(sum(weighted_contributions.values())))
    risk_score = max(0, min(risk_score, 100))

    if risk_score <= 25:
        severity = "Low"
    elif risk_score <= 50:
        severity = "Medium"
    elif risk_score <= 75:
        severity = "High"
    else:
        severity = "Critical"

    factor_labels = {
        "keyword_score": "Keyword signals",
        "url_score": "URL structure anomalies",
        "tld_score": "Suspicious domain TLD",
        "pattern_score": "Behavioral/pattern cues",
    }
    top_factors = [
        factor_labels[key]
        for key, _ in sorted(weighted_contributions.items(), key=lambda item: item[1], reverse=True)
        if weighted_contributions[key] > 0
    ][:3]

    if risk_score > 25:
        result = "Phishing"
        verdict = (
            "AI analysis suggests elevated phishing risk. Pattern detection indicates "
            "multiple signals that align with common credential-harvesting and social-engineering patterns."
        )
        if severity in ["High", "Critical"]:
            label = "high"
        else:
            label = "medium"
    else:
        result = "Safe"
        verdict = (
            "AI analysis suggests relatively low phishing risk. Pattern detection indicates "
            "limited alignment with typical high-confidence phishing markers in this sample."
        )
        label = "low"

    # Lead with confidence so the UI reads like an intelligent briefing
    confidence_line = (
        f"Heuristic model confidence: {risk_score}% — aggregated from keyword, URL, "
        f"and structural signals in this demo classifier."
    )
    ordered_reasons = [confidence_line]
    if reasons:
        ordered_reasons.extend(reasons)
    else:
        ordered_reasons.append(
            "Pattern detection indicates no strong heuristic matches; the content appears "
            "comparatively benign under the current rule set."
        )

    return {
        # Existing fields (kept for UI compatibility)
        "verdict": verdict,
        "label": label,
        "score": score,
        "reasons": ordered_reasons,
        # New fields requested
        "result": result,
        "confidence": risk_score,
        # Risk scoring engine outputs
        "risk_score": risk_score,
        "severity": severity,
        "feature_scores": feature_scores,
        "top_factors": top_factors,
        "intel_matches": intel_matches,
    }


def _normalize_analysis(raw: dict, input_type: str) -> dict:
    """
    Normalize analyzer output into a common schema while preserving
    existing API compatibility fields.
    """
    normalized = dict(raw)
    normalized["input_type"] = input_type
    normalized["factors"] = raw.get("top_factors", [])[:3]
    return normalized


def analyze_email(user_input: str) -> dict:
    return _normalize_analysis(analyze_input(user_input), "email")


def analyze_url(user_input: str) -> dict:
    result = analyze_input(user_input)
    reasons = list(result.get("reasons", []))
    reasons.append("URL analyzer mode enabled: URL-specific heuristics prioritized.")
    result["reasons"] = reasons
    return _normalize_analysis(result, "url")


def analyze_sms(user_input: str) -> dict:
    result = analyze_input(user_input)
    reasons = list(result.get("reasons", []))
    reasons.append("SMS analyzer mode enabled: message urgency and link cues reviewed.")
    result["reasons"] = reasons
    return _normalize_analysis(result, "sms")


def analyze_phone(user_input: str) -> dict:
    result = analyze_input(user_input)
    reasons = list(result.get("reasons", []))
    reasons.append("Phone analyzer mode enabled: caller-pattern indicators reviewed.")
    result["reasons"] = reasons
    return _normalize_analysis(result, "phone")


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("logged_in"):
        return redirect(url_for("index"))

    error = ""
    success = request.args.get("success", "")
    if request.method == "POST":
        email = (request.form.get("email") or "").strip()
        password = request.form.get("password") or ""
        if not email or not password:
            error = "Enter both email and password to continue."
            return render_template("login.html", error=error, success=success)

        user = find_user_by_email(email)
        if user and user.get("password") == password:
            session["logged_in"] = True
            session["username"] = user.get("username", "")
            session["email"] = user.get("email", "")
            return redirect(url_for("index"))
        error = "We couldn't match that email/password. Please try again."
    return render_template("login.html", error=error, success=success)


@app.route("/auth/google-demo", methods=["POST"])
def google_demo_auth():
    """
    Simulated Google sign-in for demo mode only (no real OAuth).
    """
    session["logged_in"] = True
    session["username"] = "Google User"
    session["email"] = "google_user@gmail.com"
    session["auth_notice"] = "Signed in with Google (Demo Mode)"
    return redirect(url_for("index"))


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if session.get("logged_in"):
        return redirect(url_for("index"))

    error = ""
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        email = (request.form.get("email") or "").strip().lower()
        password = request.form.get("password") or ""

        if not username:
            error = "Please choose a username."
        elif not EMAIL_RE.match(email):
            error = "Please enter a valid email address."
        elif not password.strip():
            error = "Please enter a password."
        elif find_user_by_email(email):
            error = "That email is already registered. Try logging in instead."
        else:
            USERS.append(
                {
                    "username": username or email.split("@")[0],
                    "email": email,
                    "password": password,
                }
            )
            return redirect(url_for("login", success="signup"))
    return render_template("signup.html", error=error)


@app.route("/logout", methods=["GET"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/", methods=["GET"])
@login_required
def index():
    return render_template(
        "index.html",
        current_username=session.get("username", "User"),
        current_email=session.get("email", ""),
        auth_notice=session.pop("auth_notice", ""),
    )


@app.route("/fake-login", methods=["GET", "POST"])
@login_required
def fake_login():
    """Educational phishing simulation page — no credentials are stored."""
    submitted = request.method == "POST"
    generated_email = ""
    generated_email_meta = {}
    auto_analysis = None
    entered_email = ""

    if submitted:
        entered_email = (request.form.get("email") or "").strip() or "user@example.com"

        # Simulate attacker-crafted follow-up phishing lure using user-entered email context.
        generated_email = (
            f"Dear user, suspicious activity detected on {entered_email}. "
            "Please verify your account at http://secure-login.xyz"
        )
        generated_email_meta = {
            "subject": "Security Alert: Verify Your Account Activity",
            "sender": "security-team@secure-login.xyz",
            "body": (
                f"Dear user, suspicious activity detected on {entered_email}. "
                "To prevent temporary suspension, verify your account details immediately."
            ),
            "link": "http://secure-login.xyz",
        }

        # Automatically run the generated lure through the analyzer (no credential storage).
        auto_analysis = analyze_email(generated_email)

    return render_template(
        "fake_login.html",
        submitted=submitted,
        entered_email=entered_email,
        generated_email=generated_email,
        generated_email_meta=generated_email_meta,
        auto_analysis=auto_analysis,
    )


@app.route("/analyze", methods=["POST"])
@login_required
def analyze():
    data = request.get_json(silent=True) or {}
    user_input = data.get("input", "")
    input_type = (data.get("type") or "email").lower()

    analyzers = {
        "email": analyze_email,
        "url": analyze_url,
        "sms": analyze_sms,
        "phone": analyze_phone,
    }
    analyzer = analyzers.get(input_type, analyze_email)
    result = analyzer(user_input)

    # Update basic analytics counters
    ANALYTICS["total_scans"] += 1
    if result.get("result") == "Phishing":
        ANALYTICS["phishing"] += 1
    else:
        ANALYTICS["safe"] += 1
    ANALYTICS["risk_sum"] += int(result.get("risk_score", 0) or 0)
    ANALYTICS["type_counts"][result.get("input_type", input_type)] = (
        ANALYTICS["type_counts"].get(result.get("input_type", input_type), 0) + 1
    )
    ANALYTICS["severity_counts"][result.get("severity", "Low")] = (
        ANALYTICS["severity_counts"].get(result.get("severity", "Low"), 0) + 1
    )

    # Store the latest 10 scans (newest first)
    SCAN_HISTORY.insert(
        0,
        {
            "input": user_input,
            "type": result.get("input_type", input_type),
            "result": result.get("result", "Safe"),
            "severity": result.get("severity", "Low"),
            "risk_score": result.get("risk_score", 0),
            "timestamp": datetime.now(timezone.utc).isoformat(),
        },
    )
    if len(SCAN_HISTORY) > MAX_HISTORY:
        del SCAN_HISTORY[MAX_HISTORY:]

    # Keep latest scan details in session for downloadable report
    session["last_scan_report"] = {
        "input": user_input,
        "type": result.get("input_type", input_type),
        "result": result.get("result", "Safe"),
        "risk_score": result.get("risk_score", result.get("confidence", 0)),
        "severity": result.get("severity", "Low"),
        "confidence": result.get("confidence", 0),
        "verdict": result.get("verdict", ""),
        "reasons": result.get("reasons", []),
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    return jsonify(result)


@app.route("/stats", methods=["GET"])
@login_required
def stats():
    """
    Lightweight analytics endpoint for the dashboard.
    """
    total = ANALYTICS.get("total_scans", 0)
    phishing = ANALYTICS.get("phishing", 0)
    risk_sum = ANALYTICS.get("risk_sum", 0)

    detection_rate = round((phishing / total) * 100, 1) if total else 0.0
    avg_risk_score = round((risk_sum / total), 1) if total else 0.0

    return jsonify(
        {
            "total_scans": total,
            "phishing": phishing,
            "safe": ANALYTICS.get("safe", 0),
            "detection_rate": detection_rate,
            "avg_risk_score": avg_risk_score,
            "channel_distribution": ANALYTICS.get("type_counts", {}),
            "severity_counts": ANALYTICS.get("severity_counts", {}),
        }
    )


@app.route("/threat-intel", methods=["GET"])
@login_required
def threat_intel():
    return jsonify(THREAT_INTEL_FEED)


@app.route("/history", methods=["GET"])
@login_required
def history():
    """
    Return recent scan history (latest first, max 10).
    """
    return jsonify({"items": SCAN_HISTORY})


@app.route("/report/download", methods=["GET"])
@login_required
def download_report():
    """
    Download the latest scan result as a plain-text report.
    """
    report = session.get("last_scan_report")
    if not report:
        return Response(
            "No scan report available yet. Run a scan first.",
            status=400,
            mimetype="text/plain",
        )

    timestamp = report.get("timestamp", "")
    reasons = report.get("reasons", [])
    reasons_text = "\n".join(f"- {item}" for item in reasons) if reasons else "- None"
    report_text = (
        "PhishGuard AI - Scan Report\n"
        "============================\n"
        f"Generated: {timestamp}\n"
        f"Type: {str(report.get('type', 'email')).upper()}\n"
        f"Result: {report.get('result', 'Safe')}\n"
        f"Risk Score: {report.get('risk_score', 0)} / 100\n"
        f"Severity: {report.get('severity', 'Low')}\n"
        f"Confidence: {report.get('confidence', 0)}%\n"
        f"Verdict: {report.get('verdict', '')}\n\n"
        "Input\n"
        "-----\n"
        f"{report.get('input', '')}\n\n"
        "Reasons\n"
        "-------\n"
        f"{reasons_text}\n"
    )

    return Response(
        report_text,
        mimetype="text/plain",
        headers={"Content-Disposition": "attachment; filename=phishguard-scan-report.txt"},
    )


if __name__ == "__main__":
    app.run(debug=True)

