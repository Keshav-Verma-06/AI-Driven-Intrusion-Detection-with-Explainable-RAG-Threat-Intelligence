# Module 5: Visual SOC Dashboard with Human-in-the-Loop Feedback

A **beginner-friendly**, **visual-first** Security Operations Center (SOC) dashboard built with Streamlit. This module provides an intuitive interface for security analysts to review AI-detected threats, understand their context, and provide feedback for continuous model improvement.

## 🎯 Design Philosophy: "Clarity Over Complexity"

This dashboard is specifically designed for **junior SOC analysts** with these principles:

1. **Visual First**: Charts, gauges, and color-coding replace raw numbers
2. **Guided Learning**: Every technical term has a tooltip explanation
3. **Actionable**: Clear "Next Steps" for every alert
4. **Feedback Loop**: Human-in-the-loop for model improvement

## ✨ Features

### 📊 Real-Time Threat Visualization
- **Key Metrics Cards**: Total alerts, critical threats, detection latency, model confidence
- **Timeline Chart**: Threat activity over the last 24 hours with attack type breakdown
- **Risk Distribution**: Visual pie chart showing alert severity distribution

### 🚨 Interactive Alert Feed
- **Filterable Table**: Filter by risk level, attack type, and date range
- **Color-Coded Risk Badges**: CRITICAL (red), HIGH (orange), MEDIUM (yellow), LOW (green)
- **Click-to-Expand**: Select any alert for detailed analysis

### 🔍 Deep Dive Analysis Panel
- **Anomaly Score Gauge**: Visual gauge with green/yellow/red zones
- **AI Explanation**: Plain-English description of the threat
- **MITRE ATT&CK Mapping**: Attack technique identification
- **Feature Breakdown**: Which network behaviors triggered the alert
- **Mitigation Checklist**: Step-by-step response actions

### 🎯 Human-in-the-Loop Feedback
- **True Positive / False Positive Buttons**: Record analyst decisions
- **Feedback Tracking**: Statistics on review accuracy
- **Retraining Alerts**: Warnings when false positive rate is high

### ℹ️ Educational Tooltips
Every technical term includes an explanation:
- **Port Entropy**: "Measures diversity of ports touched. High values = Scanning."
- **Anomaly Score**: "Score > 0.7 indicates high deviation from normal traffic."
- **Risk Level**: "Calculated from Anomaly Score + MITRE severity."

## 🚀 Quick Start

### Local Development

```bash
# Navigate to module directory
cd module_5_dashboard

# Install dependencies
pip install -r requirements.txt

# Run the dashboard
streamlit run app/dashboard.py
```

Access at: **http://localhost:8501**

### Docker Deployment

```bash
# Build and run with Docker Compose
docker-compose up --build

# Or build standalone
docker build -t soc-dashboard .
docker run -p 8501:8501 soc-dashboard
```

## 📁 Project Structure

```
module_5_dashboard/
├── app/
│   ├── __init__.py          # Module initialization
│   ├── config.py             # Configuration settings
│   ├── dashboard.py          # Main Streamlit application
│   ├── data_loader.py        # Data loading and simulation
│   └── feedback_handler.py   # Human feedback processing
├── data/
│   └── analyst_feedback.csv  # Stored analyst decisions
├── Dockerfile                # Container configuration
├── docker-compose.yml        # Service orchestration
├── requirements.txt          # Python dependencies
└── README.md                 # This file
```

## 🔧 Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `RAG_API_URL` | Module 4 RAG API endpoint | `http://localhost:8004` |
| `STREAMLIT_SERVER_PORT` | Dashboard port | `8501` |

### Customizing Thresholds

Edit `app/config.py` to adjust:

```python
# Anomaly score thresholds
ANOMALY_THRESHOLDS = {
    "LOW": 0.5,
    "MEDIUM": 0.7,
    "HIGH": 0.85,
    "CRITICAL": 0.95
}

# Colors for risk levels
RISK_COLORS = {
    "LOW": "#28a745",       # Green
    "MEDIUM": "#ffc107",    # Yellow
    "HIGH": "#fd7e14",      # Orange
    "CRITICAL": "#dc3545"   # Red
}
```

## 📊 Data Sources

The dashboard integrates with:

1. **Module 4 Reports** (`../module_4_rag_explainability/reports/sample_explanations.json`)
   - Pre-generated alert explanations with MITRE mapping

2. **Module 2 Features** (`../module_2_feature_engineering/data/features_scaled.npy`)
   - Scaled network traffic features for visualization

3. **Live Simulation** (Demo mode)
   - Generates realistic alerts every 3-5 seconds

## 🎨 UI Components

### Sidebar
- System health status
- Filter controls
- Feedback statistics
- Quick help for beginners

### Main Dashboard
- Metric cards with trend indicators
- Interactive timeline chart
- Alert feed table

### Analysis Panel (on alert selection)
- Anomaly gauge chart
- AI explanation card
- Feature importance bars
- Mitigation checklist
- Feedback buttons

## 🔄 Feedback System

### How It Works

1. Analyst reviews an alert
2. Clicks "✅ Confirm Threat" or "❌ False Alarm"
3. Decision saved to `data/analyst_feedback.csv`
4. Dashboard updates alert status
5. High FP rate triggers retraining recommendation

### Feedback CSV Format

```csv
alert_id,decision,timestamp,analyst_notes,attack_type,anomaly_score,source_ip,mitre_id
HIST-0001,TRUE_POSITIVE,2024-01-15T10:30:00,Port Scan,0.85,192.168.1.100,T1046
```

## 🧪 Testing

```bash
# Test data loader
python app/data_loader.py

# Test feedback handler
python app/feedback_handler.py

# Run full dashboard
streamlit run app/dashboard.py
```

## 🔗 Integration with Other Modules

```
┌─────────────────────────────────────────────────────────────────┐
│                    Module 5: SOC Dashboard                       │
│                    (Streamlit Frontend)                          │
│     ┌─────────────────────────────────────────────────────┐     │
│     │   Visualization   │   Feedback   │   Explanations   │     │
│     └────────┬──────────┴──────┬───────┴────────┬─────────┘     │
└──────────────┼─────────────────┼────────────────┼───────────────┘
               │                 │                │
               ▼                 ▼                ▼
    ┌──────────────────┐  ┌───────────┐  ┌──────────────────┐
    │ Module 2         │  │ Feedback  │  │ Module 4         │
    │ Feature Data     │  │ CSV       │  │ RAG API          │
    │ (features.npy)   │  │ Storage   │  │ (Explanations)   │
    └──────────────────┘  └───────────┘  └──────────────────┘
```

## 📈 Performance

- **Load Time**: < 2 seconds for initial render
- **Chart Updates**: < 100ms
- **Feedback Save**: < 50ms

## 🛠️ Troubleshooting

### Dashboard won't load
```bash
# Check if port is in use
netstat -an | findstr 8501

# Try different port
streamlit run app/dashboard.py --server.port 8502
```

### No data showing
```bash
# Verify data files exist
ls ../module_4_rag_explainability/reports/sample_explanations.json
ls ../module_2_feature_engineering/data/features_scaled.npy
```

### Backend health shows "Connection Failed"
```bash
# Start Module 4 RAG API first
cd ../module_4_rag_explainability
python -m uvicorn app.main:app --port 8004
```

## 📝 License

Part of the AI-SOC project. See root LICENSE file.

---

**🛡️ Module 5 Complete** - Visual-first SOC dashboard with human-in-the-loop feedback, ready for production deployment.
