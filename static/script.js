
// ========================================
// CYBERSHIELD AI - DASHBOARD JAVASCRIPT
// ========================================


// 1. SYSTEM HEALTH STATUS

async function checkStatus() {

    const status = document.getElementById("system-status");

    try {
        const response = await fetch("/health");

        if (!response.ok) {
            throw new Error("Backend unavailable");
        }

        status.textContent = "● SYSTEM ONLINE";
        status.style.color = "#4ade80";

    } catch (error) {

        status.textContent = "● SYSTEM OFFLINE";
        status.style.color = "#f87171";
    }
}


// COMMON API REQUEST FUNCTION

async function apiRequest(url, options = {}) {

    const response = await fetch(url, options);

    if (response.status === 401) {
        window.location.replace("/login");
        throw new Error("Session expired");
    }

    if (!response.ok) {

        let message = "Server error: " + response.status;

        try {
            const data = await response.json();
            message = JSON.stringify(data.detail) || message;
        } catch (error) {
            // Keep default error message
        }

        throw new Error(message);
    }

    return await response.json();
}


// COMMON JSON POST FUNCTION

async function postJSON(url, body) {

    return await apiRequest(url, {

        method: "POST",

        headers: {
            "Content-Type": "application/json"
        },

        body: JSON.stringify(body)
    });
}


// DISPLAY ERROR

function showError(result, error) {

    result.textContent = "Error: " + error.message;
    result.style.color = "#f87171";
}


// 2. PHISHING URL SCANNER

async function scanURL() {

    const url = document
        .getElementById("url-input").value.trim();

    const result = document
        .getElementById("phishing-result");

    if (!url) {
        result.textContent = "Please enter a URL";
        return;
    }

    result.textContent = "Analyzing URL...";

    try {

        const data = await postJSON(
            "/detect/phishing",
            { url: url }
        );

        result.textContent =
            "Prediction: " + data.prediction + "\n" +
            "Phishing Probability: " +
            data.phishing_probability + "%";

        result.style.color =
            data.prediction === "PHISHING"
            ? "#f87171"
            : "#4ade80";

        await loadAlerts();

    } catch (error) {

        showError(result, error);
    }
}


// 3. NETWORK INTRUSION DETECTION

async function scanNetwork() {

    const input = document.getElementById("network-input");
    const result = document.getElementById("network-result");

    try {

        const data = JSON.parse(input.value);

        const body = Array.isArray(data)
            ? { network_data: data }
            : data;

        const response = await postJSON(
            "/detect/network",
            body
        );

        result.textContent =
            JSON.stringify(response, null, 4);

        updateAIAnalysis(response);

        await loadAlerts();

    } catch (error) {

        showError(result, error);

    }
}
// 4. SECURITY ALERT HISTORY

async function loadAlerts() {

    const table = document
        .getElementById("alerts-table");

    try {

        const alerts = await apiRequest("/alerts");

        table.replaceChildren();

        alerts.forEach(alert => {

            const isThreat =
                alert.prediction === "ATTACK" ||
                alert.prediction === "PHISHING";

            const row = document.createElement("tr");

            const values = [
                alert.id,
                alert.attack_type,
                alert.prediction,
                new Date(alert.timestamp).toLocaleString()
            ];

            values.forEach((value, index) => {

                const cell = document.createElement("td");

                cell.textContent = value;

                if (index === 2) {

                    cell.className =
                        isThreat ? "threat" : "safe";
                }

                row.appendChild(cell);
            });

            table.appendChild(row);
        });

        await loadStatistics();

    } catch (error) {

        console.error("Alert Error:", error);

        table.replaceChildren();

        const row = table.insertRow();
        const cell = row.insertCell();

        cell.colSpan = 4;
        cell.textContent = "Unable to load detection history";
    }
}


// 5. ADVANCED THREAT ANALYTICS

async function loadStatistics() {

    try {

        const data = await apiRequest("/statistics");

        const total = data.total_scans;

        const counters = {

            "total-scans": total,

            "total-threats": data.total_threats,

            "normal-scans": data.normal_scans,

            "chart-total": total,

            "threat-rate": data.threat_rate + "%"
        };

        for (const [id, value] of Object.entries(counters)) {

            const element = document.getElementById(id);

            if (element) {
                element.textContent = value;
            }
        }

        const categories = [

            ["normal-count", data.normal_scans, "#4ade80"],

            ["phishing-count", data.phishing_attacks, "#f87171"],

            ["network-count", data.network_attacks, "#fbbf24"],

            ["brute-count", data.brute_force_attacks, "#22d3ee"],

            ["port-count", data.port_scan_attacks, "#c084fc"],

            ["dos-count", data.dos_attacks, "#fb923c"],

            ["file-count", data.file_threats, "#f472b6"]
        ];

        let start = 0;
        let segments = [];

        for (const [id, value, color] of categories) {

            const count = Number(value) || 0;

            const element = document.getElementById(id);

            if (element) {
                element.textContent = count;
            }

            if (total > 0 && count > 0) {

                const end = start + (count / total) * 100;

                segments.push(
                    `${color} ${start}% ${end}%`
                );

                start = end;
            }
        }

        const chart = document
            .getElementById("threat-chart");

        if (!chart) {
            return;
        }

        if (total === 0 || segments.length === 0) {

            chart.style.background = "#334155";

        } else {

            if (start < 99.999) {
                segments.push(
                    `#334155 ${start}% 100%`
                );
            }

            chart.style.background =
                `conic-gradient(${segments.join(", ")})`;
        }

    } catch (error) {

        console.error("Analytics Error:", error);
    }
}


// 6. RULE-BASED THREAT DETECTION

async function scanRule(type, endpoint) {

    const input = document
        .getElementById(type + "-input");

    const result = document
        .getElementById(type + "-result");

    result.textContent = "Analyzing logs...";

    try {

        const logs = JSON.parse(input.value);

        const data = await postJSON(
            "/detect/" + endpoint,
            { logs: logs }
        );

        result.textContent =
            JSON.stringify(data, null, 4);

        result.style.color =
            data.prediction === "ATTACK"
            ? "#f87171"
            : "#4ade80";

        await loadAlerts();

    } catch (error) {

        showError(result, error);
    }
}


// 7. SAMPLE SECURITY LOGS

function loadSample(type) {

    let logs = [];

    if (type === "brute") {

        for (let i = 0; i < 5; i++) {

            logs.push({

                ip: "192.0.2.10",

                status: "failed",

                timestamp: new Date(
                    Date.UTC(2026, 11, 29, 10, 0, i * 5)
                ).toISOString()
            });
        }

    } else if (type === "port") {

        const ports = [21, 22, 23, 80, 443];

        for (const port of ports) {

            logs.push({

                source_ip: "192.0.2.20",

                destination_ip: "203.0.113.50",

                destination_port: port
            });
        }

    } else if (type === "dos") {

        logs = [

            {
                source_ip: "192.0.2.30",
                destination_ip: "203.0.113.50",
                packet_count: 40
            }
        ];
    }

    document.getElementById(type + "-input").value =
        JSON.stringify(logs, null, 4);
}


// 8. CSV SECURITY LOG UPLOAD

async function uploadLogs() {

    const fileInput = document
        .getElementById("log-file");

    const detectionType = document
        .getElementById("detection-type").value;

    const result = document
        .getElementById("upload-result");

    const file = fileInput.files[0];

    if (!file) {

        result.textContent = "Please select a CSV file";
        return;
    }

    if (!file.name.toLowerCase().endsWith(".csv")) {

        result.textContent = "Only CSV files are allowed";
        return;
    }

    if (file.size > 1024 * 1024) {

        result.textContent = "File exceeds 1 MB limit";
        return;
    }

    const formData = new FormData();

    formData.append("file", file);

    formData.append("detection_type", detectionType);

    result.textContent = "Analyzing security logs...";

    try {

        const data = await apiRequest("/upload/logs", {

            method: "POST",

            body: formData
        });

        result.textContent =
            JSON.stringify(data, null, 4);

        result.style.color =
            data.result.prediction === "ATTACK"
            ? "#f87171"
            : "#4ade80";

        await loadAlerts();

    } catch (error) {

        showError(result, error);
    }
}


// 9. SUSPICIOUS FILE ANALYZER

async function scanFile() {

    const fileInput = document
        .getElementById("suspicious-file");

    const result = document
        .getElementById("file-result");

    const file = fileInput.files[0];

    if (!file) {

        result.textContent = "Please select a file";
        return;
    }

    if (file.size > 5 * 1024 * 1024) {

        result.textContent = "Maximum file size is 5 MB";
        return;
    }

    const formData = new FormData();

    formData.append("file", file);

    result.textContent = "Analyzing file...";

    try {

        const data = await apiRequest("/detect/file", {

            method: "POST",

            body: formData
        });

        result.textContent =
            JSON.stringify(data, null, 4);

        result.style.color =
            data.prediction === "SUSPICIOUS"
            ? "#f87171"
            : "#4ade80";

        await loadAlerts();

    } catch (error) {

        showError(result, error);
    }
}


// 10. THREAT INTELLIGENCE SCANNER

async function scanReputation() {

    const indicator = document
        .getElementById("indicator-input").value.trim();

    const type = document
        .getElementById("indicator-type").value;

    const result = document
        .getElementById("reputation-result");

    if (!indicator) {

        result.textContent = "Please enter an indicator";
        return;
    }

    result.textContent = "Checking reputation...";
    result.style.color = "#22d3ee";

    try {

        const data = await postJSON(
            "/detect/reputation",
            {
                indicator: indicator,
                indicator_type: type
            }
        );

        result.textContent =

            "Indicator: " + data.indicator + "\n" +

            "Type: " + data.indicator_type + "\n" +

            "Prediction: " + data.prediction + "\n" +

            "Risk Level: " + data.risk_level + "\n" +

            "Source: " + data.source;

        result.style.color =
            data.prediction === "MATCH_FOUND"
            ? "#f87171"
            : "#fbbf24";

    } catch (error) {

        showError(result, error);
    }
}


// 11. LOGOUT SYSTEM

async function logout() {

    try {

        const response = await fetch("/logout", {

            method: "POST"
        });

        if (response.ok) {

            window.location.replace("/login");

        } else {

            alert("Logout failed");
        }

    } catch (error) {

        alert("Unable to connect to server");
    }
}


// 12. SESSION VERIFICATION

async function checkSession() {

    try {

        const response = await fetch("/statistics");

        if (response.status === 401) {

            window.location.replace("/login");
        }

    } catch (error) {

        console.error("Session check failed");
    }
}


// 13. INITIALIZE DASHBOARD

document.addEventListener("DOMContentLoaded", function () {

    checkStatus();

    loadAlerts();

    setInterval(loadStatistics, 5000);

    setInterval(checkSession, 10000);

    setInterval(checkStatus, 15000);

    console.log("CyberShield AI Dashboard Ready");

});

// ========================================
// THREAT PREVENTION SYSTEM
// ========================================

async function blockIP() {

    const ip = document
        .getElementById("block-ip").value.trim();

    const reason = document
        .getElementById("block-reason").value.trim();

    const result = document
        .getElementById("prevention-result");

    if (!ip || !reason) {

        result.textContent = "Enter IP address and reason";
        return;
    }

    try {

        const data = await postJSON(
            "/prevention/block",
            {
                ip: ip,
                reason: reason
            }
        );

        result.textContent =
            JSON.stringify(data, null, 4);

        result.style.color = "#fbbf24";

        await loadPrevention();

    } catch (error) {

        showError(result, error);
    }
}


// UNBLOCK IP

async function unblockIP(ip) {

    const result = document
        .getElementById("prevention-result");

    try {

        const data = await postJSON(
            "/prevention/unblock",
            { ip: ip }
        );

        result.textContent =
            JSON.stringify(data, null, 4);

        result.style.color = "#4ade80";

        await loadPrevention();

    } catch (error) {

        showError(result, error);
    }
}


// LOAD BLOCKLIST AND HISTORY

async function loadPrevention() {

    try {

        const blocklist = await apiRequest(
            "/prevention/blocklist"
        );

        const history = await apiRequest(
            "/prevention/history"
        );

        document.getElementById(
            "blocked-count"
        ).textContent = blocklist.length;

        document.getElementById(
            "action-count"
        ).textContent = history.length;


        const table = document
            .getElementById("blocklist-table");

        table.replaceChildren();

        blocklist.forEach(item => {

            const row = table.insertRow();

            row.insertCell().textContent = item.ip;

            row.insertCell().textContent = item.reason;

            row.insertCell().textContent =
                new Date(item.blocked_at).toLocaleString();

            const action = row.insertCell();

            const button = document.createElement("button");

            button.textContent = "Unblock";

            button.style.background = "#166534";
            button.style.color = "#ffffff";

            button.onclick = function () {

                unblockIP(item.ip);

            };

            action.appendChild(button);

        });


        const historyTable = document
            .getElementById("prevention-history");

        historyTable.replaceChildren();

        history.forEach(item => {

            const row = historyTable.insertRow();

            row.insertCell().textContent = item.ip;

            const action = row.insertCell();

            action.textContent = item.action;

            action.style.color =
                item.action === "BLOCKED"
                ? "#f87171"
                : "#4ade80";

            row.insertCell().textContent =
                new Date(item.timestamp).toLocaleString();

        });

    } catch (error) {

        console.error("Prevention Error:", error);

        showError(
            document.getElementById("prevention-result"),
            error
        );
    }
}


// INITIALIZE PREVENTION CENTER

document.addEventListener("DOMContentLoaded", function () {

    loadPrevention();

    setInterval(loadPrevention, 5000);

});

// ========================================
// ADVANCED THREAT ACTIVITY CHART
// ========================================

let activityChart = null;


async function loadActivityChart() {

    const canvas = document.getElementById("activityChart");

    const status = document.getElementById("activity-status");

    if (!canvas || !status) {
        return;
    }

    try {

        const data = await apiRequest("/analytics/daily");

        const labels = data.map(item => item.date);

        const scans = data.map(item => item.total_scans);

        const threats = data.map(item => item.threats);

        const normal = data.map(item => item.normal);


        // Update existing chart

        if (activityChart) {

            activityChart.data.labels = labels;

            activityChart.data.datasets[0].data = scans;

            activityChart.data.datasets[1].data = threats;

            activityChart.data.datasets[2].data = normal;

            activityChart.update("none");

        } else {

            activityChart = new Chart(canvas, {

                type: "line",

                data: {

                    labels: labels,

                    datasets: [

                        {
                            label: "Total Scans",
                            data: scans,
                            borderColor: "#22d3ee",
                            backgroundColor: "#22d3ee20",
                            borderWidth: 3,
                            tension: 0.4,
                            pointRadius: 4,
                            fill: true
                        },

                        {
                            label: "Detected Threats",
                            data: threats,
                            borderColor: "#f87171",
                            borderWidth: 3,
                            tension: 0.4,
                            pointRadius: 4
                        },

                        {
                            label: "Normal Scans",
                            data: normal,
                            borderColor: "#4ade80",
                            borderWidth: 3,
                            tension: 0.4,
                            pointRadius: 4
                        }

                    ]

                },

                options: {

                    responsive: true,

                    maintainAspectRatio: false,

                    interaction: {
                        mode: "index",
                        intersect: false
                    },

                    plugins: {

                        legend: {
                            labels: {
                                color: "#e2e8f0"
                            }
                        }

                    },

                    scales: {

                        x: {

                            ticks: {
                                color: "#94a3b8"
                            },

                            grid: {
                                color: "#243247"
                            }

                        },

                        y: {

                            beginAtZero: true,

                            ticks: {
                                color: "#94a3b8",
                                precision: 0
                            },

                            grid: {
                                color: "#243247"
                            }

                        }

                    }

                }

            });

        }

        status.textContent =
            "Last updated: " + new Date().toLocaleTimeString();

    } catch (error) {

        status.textContent =
            "Analytics Error: " + error.message;

        console.error(error);

    }

}


// INITIALIZE ACTIVITY CHART

document.addEventListener("DOMContentLoaded", function () {

    loadActivityChart();

    setInterval(loadActivityChart, 5000);

});

// ========================================
// RECENT SECURITY ACTIVITY TIMELINE
// ========================================

async function loadTimeline() {

    const timeline = document.getElementById(
        "activity-timeline"
    );

    if (!timeline) {
        return;
    }

    try {

        const [alerts, history] = await Promise.all([

            apiRequest("/alerts"),

            apiRequest("/prevention/history")

        ]);

        const events = [];


        // Detection events

        alerts.forEach(alert => {

            const threat =
                alert.prediction === "ATTACK" ||
                alert.prediction === "PHISHING";

            events.push({

                title: alert.attack_type + " Scan",

                status: threat
                    ? "THREAT DETECTED"
                    : "NORMAL",

                timestamp: alert.timestamp,

                icon: threat ? "⚠" : "✓",

                color: threat
                    ? "#f87171"
                    : "#4ade80"

            });

        });


        // Prevention events

        history.forEach(item => {

            events.push({

                title: "IP " + item.action + ": " + item.ip,

                status: "SIMULATED",

                timestamp: item.timestamp,

                icon: "🛡",

                color: "#22d3ee"

            });

        });


        // Latest events first

        events.sort((a, b) =>

            new Date(b.timestamp) -
            new Date(a.timestamp)

        );


        timeline.replaceChildren();


        if (events.length === 0) {

            timeline.textContent =
                "No security activity recorded yet";

            return;
        }


        // Display latest 10 events

        events.slice(0, 10).forEach(event => {

            const item = document.createElement("div");

            item.className = "timeline-item";


            const icon = document.createElement("div");

            icon.className = "timeline-icon";

            icon.textContent = event.icon;

            icon.style.color = event.color;

            icon.style.background =
                event.color + "20";


            const content = document.createElement("div");

            content.className = "timeline-content";


            const title = document.createElement("div");

            title.className = "timeline-title";

            title.textContent = event.title;


            const time = document.createElement("div");

            time.className = "timeline-time";

            time.textContent =
                new Date(event.timestamp).toLocaleString();


            const status = document.createElement("div");

            status.className = "timeline-status";

            status.textContent = event.status;

            status.style.color = event.color;


            content.appendChild(title);

            content.appendChild(time);

            item.appendChild(icon);

            item.appendChild(content);

            item.appendChild(status);

            timeline.appendChild(item);

        });

    } catch (error) {

        timeline.textContent =
            "Unable to load activity: " + error.message;

    }

}


document.addEventListener("DOMContentLoaded", function () {

    loadTimeline();

    setInterval(loadTimeline, 5000);

});
// ACTIVE SIDEBAR NAVIGATION

document.addEventListener("DOMContentLoaded", function () {

    const links = document.querySelectorAll(
        ".sidebar nav a"
    );

    function updateNavigation() {

        const current = window.location.hash || "#dashboard";

        links.forEach(link => {

            link.classList.toggle(
                "active",
                link.getAttribute("href") === current
            );

        });

    }

    window.addEventListener(
        "hashchange",
        updateNavigation
    );

    updateNavigation();

});

// AUTOMATIC THREAT RESPONSE

let autoResponseEnabled = false;

function updateAutoResponseUI() {

    const status = document.getElementById(
        "auto-response-status"
    );

    const button = document.getElementById(
        "auto-response-btn"
    );

    if (!status || !button) return;

    if (autoResponseEnabled) {

        status.textContent = "● ENABLED";
        status.style.color = "#4ade80";

        button.textContent = "Disable Response";
        button.style.background = "#dc2626";

    } else {

        status.textContent = "● DISABLED";
        status.style.color = "#94a3b8";

        button.textContent = "Enable Response";
        button.style.background = "#16a34a";

    }
}


async function loadAutoResponse() {

    const button = document.getElementById(
        "auto-response-btn"
    );

    const status = document.getElementById(
        "auto-response-status"
    );

    if (!button || !status) return;

    button.disabled = true;

    try {

        const data = await apiRequest(
            "/prevention/auto-response/status"
        );

        autoResponseEnabled = data.enabled;

        updateAutoResponseUI();

        button.disabled = false;

    } catch (error) {

        status.textContent = "Status unavailable";
        status.style.color = "#f87171";

    }

}


async function toggleAutoResponse() {

    const button = document.getElementById(
        "auto-response-btn"
    );

    button.disabled = true;

    try {

        const data = await postJSON(
            "/prevention/auto-response/settings",
            {
                enabled: !autoResponseEnabled
            }
        );

        autoResponseEnabled = data.enabled;

        updateAutoResponseUI();

    } catch (error) {

        alert(error.message);

    } finally {

        await loadAutoResponse();

    }

}


document.addEventListener(
    "DOMContentLoaded",
    loadAutoResponse
);
function updateAIAnalysis(data) {

    const color = data.risk_level === "HIGH"
        ? "#f87171"
        : data.risk_level === "MEDIUM"
        ? "#fbbf24"
        : "#4ade80";

    document.getElementById("ai-probability")
        .textContent = data.attack_probability + "%";

    document.getElementById("ai-progress-fill")
        .style.width = data.attack_probability + "%";

    document.getElementById("ai-progress-fill")
        .style.background = color;

    document.getElementById("ai-anomaly-score")
        .textContent = data.anomaly_score;

    document.getElementById("ai-anomaly-status")
        .textContent = data.anomaly_detected
        ? "Anomaly Detected"
        : "Normal Behaviour";

    document.getElementById("ai-risk-level")
        .textContent = data.risk_level;

    document.getElementById("ai-risk-level")
        .style.color = color;

    document.getElementById("ai-agreement")
        .textContent = data.risk_level === "MEDIUM"
        ? "DISAGREE"
        : "AGREE";

    document.getElementById("ai-assessment")
        .textContent = data.risk_level === "HIGH"
        ? "Both models flag a threat"
        : data.risk_level === "MEDIUM"
        ? "Only one model flags a threat"
        : "Neither model flags a threat";
}

// VIRUSTOTAL THREAT INTELLIGENCE

async function scanVirusTotal() {

    const indicator = document
        .getElementById("vt-input").value.trim();

    const type = document
        .getElementById("vt-type").value;

    const status = document.getElementById("vt-status");

    const button = document.getElementById("vt-button");

    const fields = [
        "vt-malicious",
        "vt-suspicious",
        "vt-harmless",
        "vt-undetected",
        "vt-total",
        "vt-risk"
    ];

    if (!indicator) {
        status.textContent = "Please enter an indicator";
        status.style.color = "#f87171";
        return;
    }

    fields.forEach(id => {
        document.getElementById(id).textContent = "--";
    });

    button.disabled = true;
    button.textContent = "Checking Reputation...";

    status.textContent = "Connecting to VirusTotal...";
    status.style.color = "#22d3ee";

    try {

        const data = await postJSON(
            "/detect/virustotal",
            {
                indicator: indicator,
                indicator_type: type
            }
        );

        document.getElementById("vt-malicious")
            .textContent = data.malicious;

        document.getElementById("vt-suspicious")
            .textContent = data.suspicious;

        document.getElementById("vt-harmless")
            .textContent = data.harmless;

        document.getElementById("vt-undetected")
            .textContent = data.undetected;

        document.getElementById("vt-total")
            .textContent = data.total_engines;

        const risk = document.getElementById("vt-risk");

        risk.textContent = data.risk_level;

        if (data.risk_level === "HIGH") {
            risk.style.color = "#f87171";
        } else {
            risk.style.color = "#fbbf24";
        }

        status.textContent = "Reputation report retrieved";
        status.style.color = "#4ade80";

    } catch (error) {

        status.textContent = "Error: " + error.message;
        status.style.color = "#f87171";

    } finally {

        button.disabled = false;
        button.textContent = "Check Global Reputation";

    }
}

// VIRUSTOTAL THREAT INTELLIGENCE

async function scanVirusTotal() {

    const indicator = document
        .getElementById("vt-input").value.trim();

    const type = document
        .getElementById("vt-type").value;

    const status = document.getElementById("vt-status");

    const button = document.getElementById("vt-button");

    const fields = [
        "vt-malicious",
        "vt-suspicious",
        "vt-harmless",
        "vt-undetected",
        "vt-total",
        "vt-risk"
    ];

    if (!indicator) {
        status.textContent = "Please enter an indicator";
        status.style.color = "#f87171";
        return;
    }

    fields.forEach(id => {
        document.getElementById(id).textContent = "--";
    });

    button.disabled = true;
    button.textContent = "Checking Reputation...";

    status.textContent = "Connecting to VirusTotal...";
    status.style.color = "#22d3ee";

    try {

        const data = await postJSON(
            "/detect/virustotal",
            {
                indicator: indicator,
                indicator_type: type
            }
        );

        document.getElementById("vt-malicious")
            .textContent = data.malicious;

        document.getElementById("vt-suspicious")
            .textContent = data.suspicious;

        document.getElementById("vt-harmless")
            .textContent = data.harmless;

        document.getElementById("vt-undetected")
            .textContent = data.undetected;

        document.getElementById("vt-total")
            .textContent = data.total_engines;

        const risk = document.getElementById("vt-risk");

        risk.textContent = data.risk_level;

        if (data.risk_level === "HIGH") {
            risk.style.color = "#f87171";
        } else {
            risk.style.color = "#fbbf24";
        }

        status.textContent = "Reputation report retrieved";
        status.style.color = "#4ade80";

    } catch (error) {

        status.textContent = "Error: " + error.message;
        status.style.color = "#f87171";

    } finally {

        button.disabled = false;
        button.textContent = "Check Global Reputation";

    }
}
