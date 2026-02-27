# AI-SOC Dashboard Testing Checklist

Use this checklist to manually verify the Module 5 Dashboard integration.

## Pre-requisites

Before testing, ensure the following services are running:

| Service | URL | Command to Start |
|---------|-----|------------------|
| RAG API (Module 4) | http://localhost:8003 | `cd module_4_rag_explainability && python -m uvicorn app.main:app --port 8003` |
| Dashboard (Module 5) | http://localhost:8501 | `cd module_5_dashboard && streamlit run app/dashboard.py` |

---

## Visual Verification Tests

### 1. System Status Check ✓
- [ ] Open http://localhost:8501
- [ ] Look at the **Sidebar** (left panel)
- [ ] Verify: "🟢 **RAG API**: Healthy (XXms)" appears under "System Status"
- [ ] Verify: "🟢 **Dashboard**: Online" appears

**If RAG shows 🔴**: The backend service is not running or unreachable.

---

### 2. Dashboard Layout Check ✓
- [ ] **Header**: "🛡️ AI-SOC Dashboard" title visible at top
- [ ] **Key Metrics Row**: 4 metric cards visible:
  - Total Alerts Today
  - Critical Threats  
  - Avg Detection Time
  - Model Confidence
- [ ] **Timeline Chart**: "Threat Activity Timeline" area chart displayed
- [ ] **Risk Distribution**: Pie chart showing risk breakdown
- [ ] **Alert Feed**: Table with columns: Time, Source IP, Attack Type, Risk, Score, Status

---

### 3. Filters and Tooltips Check ✓
- [ ] In Sidebar: Click the **Risk Level** dropdown
- [ ] Verify you can filter by: CRITICAL, HIGH, MEDIUM, LOW
- [ ] Hover over the **ℹ️ icon** next to "Risk Level"
- [ ] Verify tooltip appears: *"Risk is calculated from Anomaly Score + MITRE severity..."*
- [ ] In "Quick Help" section, verify beginner guide is visible

---

### 4. Alert Selection and Deep Dive ✓
- [ ] In the **Alert Feed** table, identify an alert
- [ ] Use the **"Select Alert to Analyze"** dropdown
- [ ] Choose any alert ID
- [ ] Verify the **"Deep Dive Analysis"** section appears below with:
  - [ ] Color-coded header showing Attack Type and MITRE ID
  - [ ] **Anomaly Score Gauge** (0.0 to 1.0 scale)
  - [ ] **AI Explanation** card with plain-English text
  - [ ] **Feature Breakdown** with bar chart
  - [ ] **Mitigation Checklist** with checkboxes

---

### 5. Anomaly Gauge Verification ✓
- [ ] In Deep Dive section, inspect the **Anomaly Score Gauge**
- [ ] Verify gauge shows:
  - Green zone: 0 - 0.5 (Safe)
  - Yellow zone: 0.5 - 0.7 (Warning)
  - Red zone: 0.7 - 1.0 (Threat)
- [ ] Verify the needle points to the correct score value
- [ ] Read the caption below: *"Score > 0.7 indicates high deviation..."*

---

### 6. Feature Tooltip Verification ✓
- [ ] In the **Feature Breakdown** section
- [ ] Hover over any feature name (e.g., "port_entropy")
- [ ] Verify a tooltip appears explaining the feature in plain English
- [ ] Example: *"Port Entropy: Measures diversity of ports touched. High values = Scanning."*

---

### 7. Human Feedback Loop Test ✓
- [ ] In Deep Dive section, scroll to "**Your Decision**"
- [ ] Click the **"✅ Confirm Threat (True Positive)"** button
- [ ] Verify: Success toast notification appears
- [ ] Verify: Button changes to show "This alert has already been reviewed"
- [ ] **Important**: Check that `module_5_dashboard/data/analyst_feedback.csv` was updated

**To verify CSV update:**
```bash
type module_5_dashboard\data\analyst_feedback.csv
```

---

### 8. False Positive Test ✓
- [ ] Select a **different** alert that hasn't been reviewed
- [ ] Click **"❌ False Alarm (False Positive)"**
- [ ] Verify: Success notification appears
- [ ] Verify: Feedback stats in sidebar update (FP count increases)

---

### 9. Retraining Alert Test ✓
- [ ] Mark 10+ alerts as False Positive
- [ ] Verify: A **warning banner** appears in sidebar:
  - *"⚠️ High False Positive rate detected..."*
  - *"Consider reviewing and retuning detection thresholds."*

---

### 10. Mitigation Checklist Interaction ✓
- [ ] In Deep Dive, find the **Recommended Mitigation Steps**
- [ ] Click each checkbox to mark steps as complete
- [ ] Verify: Checkboxes remain checked after clicking

---

## Automated Test Verification

Run the integration test script to verify all APIs:

```bash
cd module_5_dashboard
python scripts/test_dashboard_integration.py
```

**Expected Output:**
```
✅ PASS | RAG API Health Check: API healthy with 21 documents
✅ PASS | RAG Explain Endpoint: MITRE ID: T1046, Attack: Network Service Discovery...
✅ PASS | Dashboard Load: Dashboard loaded successfully
✅ PASS | Dashboard Health Check: Streamlit health endpoint OK
✅ PASS | Feedback Storage: Feedback saved: TEST-INT-...
✅ PASS | RAG Latency (<500ms): Latency: XXXms
✅ PASS | MITRE Mapping Accuracy: Accuracy: 100% (2/2)

📊 Results: 7/7 tests passed
✅ ALL TESTS PASSED!
🎉 Module 5 Integration Complete - System Ready for Demo!
```

---

## Troubleshooting

### RAG API shows "Connection Failed"
1. Check if Module 4 is running: `curl http://localhost:8003/health`
2. Start it: `cd module_4_rag_explainability && python -m uvicorn app.main:app --port 8003`

### Dashboard won't load
1. Check port availability: `netstat -an | findstr 8501`
2. Try different port: `streamlit run app/dashboard.py --server.port 8502`

### Tooltips not appearing
1. Ensure JavaScript is enabled in browser
2. Try refreshing with Ctrl+Shift+R (hard refresh)

### Feedback not saving
1. Check write permissions on `module_5_dashboard/data/` directory
2. Verify file isn't locked by another process

---

## Sign-Off

Once all tests pass:

- [ ] All visual checks completed
- [ ] Integration test script passes (7/7)
- [ ] Feedback CSV contains test entries
- [ ] RAG API responds < 500ms

**✅ Module 5 Integration Complete. Full End-to-End System Ready for Demo.**

---

*Last updated: February 27, 2026*
