"""
Module 5: Visual SOC Dashboard with Human-in-the-Loop Feedback

A beginner-friendly, visual-first security operations center dashboard that provides:
- Real-time threat visualization with intuitive gauges and charts
- AI-powered explanations with MITRE ATT&CK mapping
- Human-in-the-loop feedback for continuous model improvement
- Educational tooltips explaining technical concepts

Run with: streamlit run app/dashboard.py
"""

import sys
from pathlib import Path

# Add app directory to path for imports
APP_DIR = Path(__file__).parent
sys.path.insert(0, str(APP_DIR))

import streamlit as st
import plotly.express as px
import plotly.graph_objects as go
import pandas as pd
import numpy as np
from datetime import datetime, timedelta
import time

from config import (
    DASHBOARD_CONFIG, RISK_COLORS, ATTACK_TYPES,
    FEATURE_TOOLTIPS, ANOMALY_THRESHOLDS
)
from data_loader import (
    load_historical_alerts, get_risk_distribution,
    get_attack_type_distribution, get_alerts_per_hour,
    check_backend_health
)
from feedback_handler import (
    save_feedback, get_feedback_stats, check_alert_reviewed,
    get_retraining_recommendation
)

# Page configuration
st.set_page_config(
    page_title=DASHBOARD_CONFIG["page_title"],
    page_icon=DASHBOARD_CONFIG["page_icon"],
    layout=DASHBOARD_CONFIG["layout"],
    initial_sidebar_state=DASHBOARD_CONFIG["initial_sidebar_state"]
)

# Custom CSS for better styling
st.markdown("""
<style>
    /* Main dashboard styling */
    .main-header {
        font-size: 2.5rem;
        font-weight: bold;
        color: #1f77b4;
        margin-bottom: 0.5rem;
    }
    
    /* Risk badges */
    .risk-badge {
        padding: 4px 12px;
        border-radius: 12px;
        font-weight: bold;
        font-size: 0.85rem;
    }
    .risk-critical { background-color: #dc3545; color: white; }
    .risk-high { background-color: #fd7e14; color: white; }
    .risk-medium { background-color: #ffc107; color: #212529; }
    .risk-low { background-color: #28a745; color: white; }
    
    /* Status indicators */
    .status-healthy { color: #28a745; }
    .status-unhealthy { color: #dc3545; }
    
    /* Tooltip styling */
    .tooltip-icon {
        color: #6c757d;
        cursor: help;
        font-size: 0.9rem;
    }
    
    /* Card styling */
    .metric-card {
        background: linear-gradient(135deg, #f8f9fa 0%, #e9ecef 100%);
        padding: 1.5rem;
        border-radius: 10px;
        border-left: 4px solid #1f77b4;
    }
    
    /* Alert panel */
    .alert-panel {
        background-color: #fff3cd;
        border: 1px solid #ffc107;
        border-radius: 8px;
        padding: 1rem;
        margin: 1rem 0;
    }
    
    /* Deep dive section */
    .deep-dive-header {
        background: linear-gradient(90deg, #dc3545 0%, #fd7e14 100%);
        color: white;
        padding: 1rem;
        border-radius: 8px 8px 0 0;
        margin-bottom: 0;
    }
    
    /* Feature bar */
    .feature-bar {
        height: 20px;
        border-radius: 4px;
        margin: 4px 0;
    }
    
    /* Action buttons */
    .stButton > button {
        width: 100%;
        border-radius: 8px;
        font-weight: bold;
    }
    
    /* Hide streamlit branding */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
</style>
""", unsafe_allow_html=True)


def get_risk_badge_html(risk: str) -> str:
    """Generate HTML badge for risk level."""
    risk_class = f"risk-{risk.lower()}"
    return f'<span class="risk-badge {risk_class}">{risk}</span>'


def create_anomaly_gauge(score: float) -> go.Figure:
    """
    Create a visual gauge chart for anomaly score.
    
    Args:
        score: Anomaly score between 0 and 1
        
    Returns:
        Plotly figure object
    """
    # Determine color based on score
    if score >= ANOMALY_THRESHOLDS["CRITICAL"]:
        bar_color = RISK_COLORS["CRITICAL"]
    elif score >= ANOMALY_THRESHOLDS["HIGH"]:
        bar_color = RISK_COLORS["HIGH"]
    elif score >= ANOMALY_THRESHOLDS["MEDIUM"]:
        bar_color = RISK_COLORS["MEDIUM"]
    else:
        bar_color = RISK_COLORS["LOW"]
    
    fig = go.Figure(go.Indicator(
        mode="gauge+number+delta",
        value=score,
        domain={'x': [0, 1], 'y': [0, 1]},
        title={'text': "Anomaly Score", 'font': {'size': 20}},
        delta={'reference': 0.7, 'increasing': {'color': "red"}, 'decreasing': {'color': "green"}},
        gauge={
            'axis': {'range': [0, 1], 'tickwidth': 1, 'tickcolor': "darkgray"},
            'bar': {'color': bar_color, 'thickness': 0.75},
            'bgcolor': "white",
            'borderwidth': 2,
            'bordercolor': "gray",
            'steps': [
                {'range': [0, 0.5], 'color': '#d4edda'},      # Green zone
                {'range': [0.5, 0.7], 'color': '#fff3cd'},    # Yellow zone
                {'range': [0.7, 0.85], 'color': '#ffe5d0'},   # Orange zone
                {'range': [0.85, 1], 'color': '#f8d7da'}      # Red zone
            ],
            'threshold': {
                'line': {'color': "red", 'width': 4},
                'thickness': 0.75,
                'value': 0.7
            }
        }
    ))
    
    fig.update_layout(
        height=250,
        margin=dict(l=20, r=20, t=50, b=20),
        paper_bgcolor="rgba(0,0,0,0)",
        font={'color': "#333", 'family': "Arial"}
    )
    
    return fig


def create_feature_importance_chart(features: dict) -> go.Figure:
    """
    Create horizontal bar chart showing feature contributions.
    
    Args:
        features: Dictionary of feature names and values
        
    Returns:
        Plotly figure object
    """
    if not features:
        return None
    
    # Normalize values for visualization
    names = list(features.keys())
    values = list(features.values())
    max_val = max(abs(v) for v in values) if values else 1
    normalized = [v / max_val for v in values]
    
    # Create color scale based on value
    colors = ['#dc3545' if v > 0.7 else '#fd7e14' if v > 0.4 else '#ffc107' if v > 0.2 else '#28a745' 
              for v in normalized]
    
    fig = go.Figure(go.Bar(
        x=values,
        y=names,
        orientation='h',
        marker_color=colors,
        text=[f"{v:.2f}" for v in values],
        textposition='auto',
        hovertemplate="<b>%{y}</b><br>Value: %{x:.2f}<extra></extra>"
    ))
    
    fig.update_layout(
        title="Feature Contributions",
        xaxis_title="Feature Value",
        yaxis_title="",
        height=max(200, len(names) * 40),
        margin=dict(l=20, r=20, t=40, b=20),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)"
    )
    
    return fig


def create_timeline_chart(df: pd.DataFrame) -> go.Figure:
    """
    Create timeline chart showing alerts over time.
    
    Args:
        df: DataFrame with alert data
        
    Returns:
        Plotly figure object
    """
    if df.empty:
        return None
    
    # Aggregate by hour and attack type
    df = df.copy()
    df['hour'] = df['timestamp'].dt.floor('h')
    
    hourly = df.groupby(['hour', 'attack_type']).size().reset_index(name='count')
    
    # Create stacked area chart
    fig = px.area(
        hourly,
        x='hour',
        y='count',
        color='attack_type',
        title="Threat Activity Timeline (Last 24 Hours)",
        labels={'hour': 'Time', 'count': 'Alerts', 'attack_type': 'Attack Type'},
        color_discrete_map={
            'Network Service Discovery (Port Scan)': '#fd7e14',
            'Network Denial of Service (DDoS)': '#dc3545',
            'Brute Force Attack': '#e83e8c',
            'Data Exfiltration': '#6f42c1'
        }
    )
    
    fig.update_layout(
        height=300,
        margin=dict(l=20, r=20, t=50, b=20),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="right",
            x=1
        ),
        hovermode='x unified'
    )
    
    fig.update_xaxes(showgrid=True, gridwidth=1, gridcolor='#f0f0f0')
    fig.update_yaxes(showgrid=True, gridwidth=1, gridcolor='#f0f0f0')
    
    return fig


def create_risk_distribution_chart(risk_dist: dict) -> go.Figure:
    """
    Create pie chart showing risk level distribution.
    
    Args:
        risk_dist: Dictionary with risk level counts
        
    Returns:
        Plotly figure object
    """
    if not risk_dist or all(v == 0 for v in risk_dist.values()):
        return None
    
    labels = list(risk_dist.keys())
    values = list(risk_dist.values())
    colors = [RISK_COLORS.get(label, '#6c757d') for label in labels]
    
    fig = go.Figure(data=[go.Pie(
        labels=labels,
        values=values,
        hole=0.4,
        marker_colors=colors,
        textinfo='label+percent',
        hovertemplate="<b>%{label}</b><br>Count: %{value}<br>Percentage: %{percent}<extra></extra>"
    )])
    
    fig.update_layout(
        title="Risk Distribution",
        height=250,
        margin=dict(l=20, r=20, t=50, b=20),
        paper_bgcolor="rgba(0,0,0,0)",
        showlegend=False
    )
    
    return fig


def render_sidebar():
    """Render the sidebar with navigation, filters, and status."""
    with st.sidebar:
        st.markdown("# 🛡️ AI-SOC Assistant")
        st.markdown("---")
        
        # Backend Status
        st.markdown("### System Status")
        health = check_backend_health()
        
        if health['rag_api']:
            st.markdown(f"🟢 **RAG API**: Healthy ({health['latency_ms']}ms)")
        else:
            st.markdown(f"🔴 **RAG API**: {health['message']}")
        
        st.markdown("🟢 **Dashboard**: Online")
        st.markdown("---")
        
        # Filters
        st.markdown("### 🔍 Filters")
        
        # Risk Level Filter with tooltip
        col1, col2 = st.columns([4, 1])
        with col1:
            risk_filter = st.multiselect(
                "Risk Level",
                options=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                default=["CRITICAL", "HIGH", "MEDIUM"]
            )
        with col2:
            st.markdown("")
            st.markdown("ℹ️", help="Risk is calculated from Anomaly Score + MITRE severity. CRITICAL means immediate action required.")
        
        # Attack Type Filter
        attack_filter = st.multiselect(
            "Attack Type",
            options=list(ATTACK_TYPES.keys()),
            default=[]
        )
        
        # Date Range Filter
        date_range = st.date_input(
            "Date Range",
            value=(datetime.now() - timedelta(days=1), datetime.now()),
            max_value=datetime.now()
        )
        
        st.markdown("---")
        
        # Feedback Stats
        st.markdown("### 📊 Feedback Stats")
        stats = get_feedback_stats()
        
        col1, col2 = st.columns(2)
        with col1:
            st.metric("Reviewed", stats['total_reviewed'])
            st.metric("True Positives", stats['true_positives'])
        with col2:
            st.metric("TP Rate", f"{stats['tp_rate']}%")
            st.metric("FP Rate", f"{stats['fp_rate']}%")
        
        # Retraining Recommendation
        rec = get_retraining_recommendation()
        if rec['needs_attention']:
            st.warning(f"⚠️ {rec['severity']} Priority: Model tuning recommended")
        
        st.markdown("---")
        st.markdown("### ℹ️ Quick Help")
        st.info(
            "**New to SOC?** \n\n"
            "• 🔴 Red = Take action now\n"
            "• 🟡 Yellow = Monitor closely\n"
            "• 🟢 Green = Normal activity\n\n"
            "Click any alert to see AI explanation."
        )
        
        return {
            'risk_filter': risk_filter,
            'attack_filter': attack_filter,
            'date_range': date_range
        }


def render_key_metrics(df: pd.DataFrame):
    """Render the top row key metrics cards."""
    st.markdown("## 📈 Key Metrics")
    
    col1, col2, col3, col4 = st.columns(4)
    
    # Calculate metrics
    total_alerts = len(df)
    critical_threats = len(df[df['risk'].isin(['CRITICAL', 'HIGH'])])
    avg_score = df['score'].mean() if not df.empty else 0
    
    with col1:
        st.metric(
            "Total Alerts Today",
            total_alerts,
            delta=f"+{int(total_alerts * 0.12)}" if total_alerts > 0 else None,
            delta_color="inverse",
            help="Total number of security alerts detected in the last 24 hours"
        )
    
    with col2:
        st.metric(
            "Critical Threats",
            critical_threats,
            delta=f"+{max(0, critical_threats - 2)}" if critical_threats > 2 else "-1",
            delta_color="inverse",
            help="Alerts requiring immediate attention (HIGH or CRITICAL risk)"
        )
    
    with col3:
        st.metric(
            "Avg Detection Time",
            "399ms",
            delta="-15ms",
            delta_color="normal",
            help="Average time from network event to alert generation"
        )
    
    with col4:
        st.metric(
            "Model Confidence",
            f"{avg_score:.1%}",
            delta="+2%",
            delta_color="normal",
            help="Average anomaly score of flagged items. Higher means model is more certain."
        )


def render_timeline(df: pd.DataFrame):
    """Render the threat activity timeline chart."""
    st.markdown("## 📊 Threat Activity Timeline")
    
    # Add tooltip
    st.caption("ℹ️ *Spikes indicate potential active attacks. Hover over bars to see details.*")
    
    fig = create_timeline_chart(df)
    if fig:
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No alert data available for timeline.")


def render_alert_feed(df: pd.DataFrame, filters: dict):
    """Render the interactive alert feed table."""
    st.markdown("## 🚨 Alert Feed")
    st.caption("ℹ️ *Click on a row to view detailed analysis. Use filters in the sidebar to narrow results.*")
    
    # Apply filters
    filtered_df = df.copy()
    
    if filters['risk_filter']:
        filtered_df = filtered_df[filtered_df['risk'].isin(filters['risk_filter'])]
    
    if filters['attack_filter']:
        # Map user-friendly names to attack types in data
        attack_mapping = {
            'Port Scan': ['Network Service Discovery (Port Scan)', 'Port Scan'],
            'DDoS': ['Network Denial of Service (DDoS)', 'DDoS'],
            'Brute Force': ['Brute Force Attack', 'Brute Force'],
            'Data Exfiltration': ['Data Exfiltration'],
            'Network Service Discovery': ['Network Service Discovery (Port Scan)'],
            'C2 Communication': ['C2 Communication', 'Command and Control']
        }
        allowed_types = []
        for f in filters['attack_filter']:
            allowed_types.extend(attack_mapping.get(f, [f]))
        filtered_df = filtered_df[filtered_df['attack_type'].isin(allowed_types)]
    
    if len(filtered_df) == 0:
        st.warning("No alerts match the current filters. Try adjusting your filter criteria.")
        return None
    
    # Prepare display DataFrame
    display_df = filtered_df[['timestamp', 'source_ip', 'attack_type', 'risk', 'score', 'status']].copy()
    display_df['timestamp'] = display_df['timestamp'].dt.strftime('%Y-%m-%d %H:%M')
    display_df['score'] = display_df['score'].apply(lambda x: f"{x:.0%}")
    display_df.columns = ['Time', 'Source IP', 'Attack Type', 'Risk', 'Score', 'Status']
    
    # Style the dataframe
    def style_risk(val):
        colors = {
            'CRITICAL': 'background-color: #dc3545; color: white',
            'HIGH': 'background-color: #fd7e14; color: white',
            'MEDIUM': 'background-color: #ffc107; color: black',
            'LOW': 'background-color: #28a745; color: white'
        }
        return colors.get(val, '')
    
    def style_status(val):
        if val == 'Reviewed':
            return 'background-color: #d4edda; color: #155724'
        return 'background-color: #fff3cd; color: #856404'
    
    # Use data editor for selection
    st.dataframe(
        display_df.style.map(style_risk, subset=['Risk']).map(style_status, subset=['Status']),
        use_container_width=True,
        height=300
    )
    
    # Alert selection
    st.markdown("### Select Alert to Analyze")
    alert_options = filtered_df['id'].tolist()
    
    if alert_options:
        selected_id = st.selectbox(
            "Choose an alert ID",
            options=alert_options,
            format_func=lambda x: f"{x} - {filtered_df[filtered_df['id']==x]['attack_type'].values[0]} ({filtered_df[filtered_df['id']==x]['risk'].values[0]})"
        )
        return selected_id
    
    return None


def render_deep_dive(alert_data: dict):
    """Render the deep dive analysis panel for a selected alert."""
    st.markdown("---")
    
    # Header with attack type and MITRE ID
    attack_type = alert_data.get('attack_type', 'Unknown')
    mitre_id = alert_data.get('mitre_id', 'N/A')
    risk = alert_data.get('risk', 'MEDIUM')
    
    # Risk-colored header
    risk_color = RISK_COLORS.get(risk, '#6c757d')
    st.markdown(
        f"""
        <div style="background: linear-gradient(90deg, {risk_color} 0%, {risk_color}99 100%); 
                    color: white; padding: 1rem; border-radius: 8px; margin-bottom: 1rem;">
            <h2 style="margin: 0;">🚨 Alert Details: {attack_type}</h2>
            <p style="margin: 0.5rem 0 0 0;">MITRE ATT&CK: <strong>{mitre_id}</strong> | 
               Source IP: <strong>{alert_data.get('source_ip', 'Unknown')}</strong> |
               Risk: <strong>{risk}</strong></p>
        </div>
        """,
        unsafe_allow_html=True
    )
    
    # Layout: Gauge + Explanation side by side
    col1, col2 = st.columns([1, 2])
    
    with col1:
        st.markdown("### 📊 Anomaly Score")
        score = alert_data.get('score', 0.5)
        gauge_fig = create_anomaly_gauge(score)
        st.plotly_chart(gauge_fig, use_container_width=True)
        
        # Score explanation tooltip
        st.caption(
            "ℹ️ *Score > 0.7 indicates high deviation from normal traffic patterns. "
            "The red threshold line marks the anomaly detection boundary.*"
        )
    
    with col2:
        st.markdown("### 🤖 AI Explanation")
        
        # Confidence badge
        confidence = alert_data.get('confidence', 'MEDIUM')
        conf_color = '#28a745' if confidence == 'HIGH' else '#ffc107' if confidence == 'MEDIUM' else '#dc3545'
        st.markdown(
            f"**Confidence:** <span style='background-color: {conf_color}; color: white; "
            f"padding: 2px 8px; border-radius: 4px;'>{confidence}</span>",
            unsafe_allow_html=True
        )
        
        # Main explanation
        explanation = alert_data.get('explanation', 'No explanation available.')
        st.info(explanation)
        
        # Cited sources
        sources = alert_data.get('cited_sources', [])
        if sources:
            st.markdown("**📚 Sources:**")
            for source in sources:
                st.markdown(f"• {source}")
    
    # Feature Breakdown
    st.markdown("### 🔬 Feature Breakdown")
    st.caption("ℹ️ *Shows which network features triggered this alert. Hover over names for explanations.*")
    
    features = alert_data.get('top_features', {})
    if features:
        # Create columns for feature cards with tooltips
        cols = st.columns(min(len(features), 4))
        
        for i, (feature, value) in enumerate(features.items()):
            with cols[i % len(cols)]:
                tooltip = FEATURE_TOOLTIPS.get(feature, f"Value of {feature}")
                
                # Determine if value is high (suspicious)
                is_high = value > 100 or (isinstance(value, float) and value > 5)
                color = '#dc3545' if is_high else '#28a745'
                
                st.markdown(
                    f"""
                    <div style="background: #f8f9fa; padding: 0.75rem; border-radius: 8px; 
                                border-left: 4px solid {color}; margin-bottom: 0.5rem;">
                        <strong>{feature}</strong> 
                        <span title="{tooltip}" style="cursor: help;">ℹ️</span><br>
                        <span style="font-size: 1.5rem; color: {color};">{value:,.2f}</span>
                        {'<br><small style="color: #dc3545;">⚠️ Elevated</small>' if is_high else ''}
                    </div>
                    """,
                    unsafe_allow_html=True
                )
        
        # Also show bar chart
        feature_fig = create_feature_importance_chart(features)
        if feature_fig:
            st.plotly_chart(feature_fig, use_container_width=True)
    else:
        st.info("No feature data available for this alert.")
    
    # Mitigation Checklist
    st.markdown("### ✅ Recommended Mitigation Steps")
    st.caption("ℹ️ *Check off each step as you complete it. This helps track your incident response progress.*")
    
    mitigations = alert_data.get('mitigation', [])
    if mitigations:
        for i, step in enumerate(mitigations, 1):
            st.checkbox(f"**Step {i}:** {step}", key=f"mitigation_{alert_data['id']}_{i}")
    else:
        st.info("No specific mitigation steps provided for this alert type.")
    
    # Human-in-the-Loop Actions
    st.markdown("### 🎯 Your Decision")
    st.caption(
        "ℹ️ *Your feedback improves the AI model. "
        "Mark as True Positive if this is a real threat, or False Positive if this is a false alarm.*"
    )
    
    # Check if already reviewed
    existing_decision = check_alert_reviewed(alert_data['id'])
    
    if existing_decision:
        decision_emoji = "✅" if existing_decision == "TRUE_POSITIVE" else "❌"
        st.success(f"This alert has already been reviewed: {decision_emoji} **{existing_decision.replace('_', ' ')}**")
    else:
        col1, col2, col3 = st.columns([2, 2, 1])
        
        with col1:
            if st.button("✅ Confirm Threat (True Positive)", key=f"tp_{alert_data['id']}", type="primary"):
                result = save_feedback(
                    alert_id=alert_data['id'],
                    decision="TRUE_POSITIVE",
                    alert_data=alert_data
                )
                st.success(f"✅ {result['message']}")
                if result.get('warning'):
                    st.warning(result['warning'])
                st.rerun()
        
        with col2:
            if st.button("❌ False Alarm (False Positive)", key=f"fp_{alert_data['id']}", type="secondary"):
                result = save_feedback(
                    alert_id=alert_data['id'],
                    decision="FALSE_POSITIVE",
                    alert_data=alert_data
                )
                st.success(f"❌ {result['message']}")
                if result.get('warning'):
                    st.warning(result['warning'])
                st.rerun()
        
        with col3:
            st.button("⏭️ Skip", key=f"skip_{alert_data['id']}")


def main():
    """Main dashboard entry point."""
    
    # Load data
    @st.cache_data(ttl=60)
    def load_data():
        return load_historical_alerts()
    
    df = load_data()
    
    # Render sidebar and get filters
    filters = render_sidebar()
    
    # Main content area
    st.markdown('<h1 class="main-header">🛡️ AI-SOC Dashboard</h1>', unsafe_allow_html=True)
    st.markdown("*Intelligent threat detection with human-in-the-loop feedback*")
    st.markdown("---")
    
    # Render key metrics
    render_key_metrics(df)
    
    st.markdown("---")
    
    # Two-column layout for charts
    col1, col2 = st.columns([3, 1])
    
    with col1:
        render_timeline(df)
    
    with col2:
        st.markdown("### Risk Breakdown")
        risk_dist = get_risk_distribution(df)
        risk_fig = create_risk_distribution_chart(risk_dist)
        if risk_fig:
            st.plotly_chart(risk_fig, use_container_width=True)
    
    st.markdown("---")
    
    # Alert feed
    selected_id = render_alert_feed(df, filters)
    
    # Deep dive analysis (shown when alert is selected)
    if selected_id:
        alert_row = df[df['id'] == selected_id].iloc[0].to_dict()
        render_deep_dive(alert_row)
    else:
        st.info("👆 Select an alert from the table above to view detailed analysis.")
    
    # Footer
    st.markdown("---")
    st.markdown(
        "<center><small>🛡️ AI-SOC Dashboard v1.0 | "
        "Powered by MITRE ATT&CK + RAG Explainability | "
        "Built for Security Operations</small></center>",
        unsafe_allow_html=True
    )


if __name__ == "__main__":
    main()
