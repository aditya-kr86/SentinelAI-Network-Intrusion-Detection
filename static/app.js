// ============================================================================
//  SecureNet AI - Network Intrusion Detection System
//  JavaScript Application Logic
// ============================================================================

// Sample data for quick-fill buttons
const samples = {
    normal: {
        duration: 0, protocol_type: "tcp", service: "http", flag: "SF",
        src_bytes: 215, dst_bytes: 45076, land: 0, wrong_fragment: 0,
        urgent: 0, hot: 0, num_failed_logins: 0, logged_in: 1,
        num_compromised: 0, root_shell: 0, su_attempted: 0, num_root: 0,
        num_file_creations: 0, num_shells: 0, num_access_files: 0,
        num_outbound_cmds: 0, is_host_login: 0, is_guest_login: 0,
        count: 8, srv_count: 8, serror_rate: 0.0, srv_serror_rate: 0.0,
        rerror_rate: 0.0, srv_rerror_rate: 0.0, same_srv_rate: 1.0,
        diff_srv_rate: 0.0, srv_diff_host_rate: 0.0, dst_host_count: 255,
        dst_host_srv_count: 255, dst_host_same_srv_rate: 1.0,
        dst_host_diff_srv_rate: 0.0, dst_host_same_src_port_rate: 0.0,
        dst_host_srv_diff_host_rate: 0.0, dst_host_serror_rate: 0.0,
        dst_host_srv_serror_rate: 0.0, dst_host_rerror_rate: 0.0,
        dst_host_srv_rerror_rate: 0.0
    },
    dos: {
        duration: 0, protocol_type: "tcp", service: "private", flag: "S0",
        src_bytes: 0, dst_bytes: 0, land: 0, wrong_fragment: 0,
        urgent: 0, hot: 0, num_failed_logins: 0, logged_in: 0,
        num_compromised: 0, root_shell: 0, su_attempted: 0, num_root: 0,
        num_file_creations: 0, num_shells: 0, num_access_files: 0,
        num_outbound_cmds: 0, is_host_login: 0, is_guest_login: 0,
        count: 123, srv_count: 6, serror_rate: 1.0, srv_serror_rate: 1.0,
        rerror_rate: 0.0, srv_rerror_rate: 0.0, same_srv_rate: 0.05,
        diff_srv_rate: 0.07, srv_diff_host_rate: 0.0, dst_host_count: 255,
        dst_host_srv_count: 26, dst_host_same_srv_rate: 0.1,
        dst_host_diff_srv_rate: 0.05, dst_host_same_src_port_rate: 0.0,
        dst_host_srv_diff_host_rate: 0.0, dst_host_serror_rate: 1.0,
        dst_host_srv_serror_rate: 1.0, dst_host_rerror_rate: 0.0,
        dst_host_srv_rerror_rate: 0.0
    },
    probe: {
        duration: 0, protocol_type: "icmp", service: "eco_i", flag: "SF",
        src_bytes: 18, dst_bytes: 0, land: 0, wrong_fragment: 0,
        urgent: 0, hot: 0, num_failed_logins: 0, logged_in: 0,
        num_compromised: 0, root_shell: 0, su_attempted: 0, num_root: 0,
        num_file_creations: 0, num_shells: 0, num_access_files: 0,
        num_outbound_cmds: 0, is_host_login: 0, is_guest_login: 0,
        count: 1, srv_count: 1, serror_rate: 0.0, srv_serror_rate: 0.0,
        rerror_rate: 0.0, srv_rerror_rate: 0.0, same_srv_rate: 1.0,
        diff_srv_rate: 0.0, srv_diff_host_rate: 0.0, dst_host_count: 1,
        dst_host_srv_count: 16, dst_host_same_srv_rate: 1.0,
        dst_host_diff_srv_rate: 0.0, dst_host_same_src_port_rate: 1.0,
        dst_host_srv_diff_host_rate: 1.0, dst_host_serror_rate: 0.0,
        dst_host_srv_serror_rate: 0.0, dst_host_rerror_rate: 0.0,
        dst_host_srv_rerror_rate: 0.0
    },
    r2l: {
        duration: 15159, protocol_type: "tcp", service: "ftp", flag: "SF",
        src_bytes: 350, dst_bytes: 1185, land: 0, wrong_fragment: 0,
        urgent: 0, hot: 6, num_failed_logins: 0, logged_in: 1,
        num_compromised: 0, root_shell: 0, su_attempted: 0, num_root: 0,
        num_file_creations: 0, num_shells: 0, num_access_files: 0,
        num_outbound_cmds: 0, is_host_login: 0, is_guest_login: 1,
        count: 1, srv_count: 2, serror_rate: 0.0, srv_serror_rate: 0.0,
        rerror_rate: 0.0, srv_rerror_rate: 0.0, same_srv_rate: 1.0,
        diff_srv_rate: 0.0, srv_diff_host_rate: 1.0, dst_host_count: 255,
        dst_host_srv_count: 142, dst_host_same_srv_rate: 0.56,
        dst_host_diff_srv_rate: 0.02, dst_host_same_src_port_rate: 0.0,
        dst_host_srv_diff_host_rate: 0.0, dst_host_serror_rate: 0.0,
        dst_host_srv_serror_rate: 0.0, dst_host_rerror_rate: 0.0,
        dst_host_srv_rerror_rate: 0.0
    }
};

// Security recommendations by attack type
const recommendations = {
    normal: {
        type: "safe",
        header: "✅ Traffic Verified Safe",
        items: [
            "Continue monitoring network traffic",
            "Review access logs periodically",
            "Maintain current security configurations"
        ]
    },
    dos: {
        type: "alert",
        header: "🚨 Immediate Action Required",
        items: [
            "Enable DDoS protection immediately",
            "Rate limit incoming connections",
            "Block source IP addresses",
            "Notify security operations center"
        ]
    },
    probe: {
        type: "alert",
        header: "⚠️ Security Investigation Needed",
        items: [
            "Review firewall rules and access controls",
            "Check for unauthorized port scanning",
            "Enable enhanced logging",
            "Consider implementing IPS rules"
        ]
    },
    r2l: {
        type: "alert",
        header: "🔐 Authentication Alert",
        items: [
            "Force password reset for affected accounts",
            "Enable multi-factor authentication",
            "Review authentication logs",
            "Check for brute force attempt patterns"
        ]
    },
    u2r: {
        type: "alert",
        header: "💀 Critical Security Breach",
        items: [
            "Isolate affected systems immediately",
            "Initiate incident response procedure",
            "Preserve forensic evidence",
            "Notify security leadership"
        ]
    },
    attack: {
        type: "alert",
        header: "⚠️ Attack Detected",
        items: [
            "Investigate traffic patterns immediately",
            "Review recent security logs",
            "Block suspicious source IPs",
            "Escalate to security team if needed"
        ]
    },
    anomaly: {
        type: "alert",
        header: "⚠️ Anomalous Activity Detected",
        items: [
            "Investigate traffic patterns immediately",
            "Review recent security logs",
            "Block suspicious source IPs",
            "Escalate to security team if needed"
        ]
    }
};

// Fill form with sample data - animated for demo effect
function fillForm(type) {
    const data = samples[type];
    if (!data) return;
    
    const form = document.getElementById('manual-form');
    const fields = form.querySelectorAll('input, select');
    
    let delay = 0;
    const delayIncrement = 20;
    
    fields.forEach(field => {
        const fieldName = field.name;
        if (data.hasOwnProperty(fieldName)) {
            setTimeout(() => {
                field.value = data[fieldName];
                field.classList.add('highlight-change');
                setTimeout(() => field.classList.remove('highlight-change'), 600);
            }, delay);
            delay += delayIncrement;
        }
    });
    
    // Scroll to form on mobile
    setTimeout(() => {
        const formCard = document.querySelector('.form-column .card');
        if (window.innerWidth <= 1024 && formCard) {
            formCard.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
    }, delay + 100);
}

// Submit the manual form
async function submitManualForm(event) {
    event.preventDefault();
    
    const form = document.getElementById('manual-form');
    const formData = new FormData(form);
    const data = {};
    
    for (let [key, value] of formData.entries()) {
        // Convert numeric fields
        if (!['protocol_type', 'service', 'flag'].includes(key)) {
            data[key] = parseFloat(value) || 0;
        } else {
            data[key] = value;
        }
    }
    
    await analyzeTraffic(data);
}

// Analyze traffic via API
async function analyzeTraffic(data) {
    const resultContainer = document.getElementById('result-container');
    
    // Show loading state
    resultContainer.innerHTML = `
        <div class="loading">
            <div class="spinner"></div>
            <div style="color: var(--text-secondary);">Analyzing traffic patterns...</div>
        </div>
    `;
    
    try {
        const response = await fetch('/predict', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(data)
        });
        
        if (!response.ok) {
            throw new Error(`Server error: ${response.status}`);
        }
        
        const result = await response.json();
        // Pass input data to displayResult for better attack type detection
        result.inputData = data;
        displayResult(result);
    } catch (error) {
        resultContainer.innerHTML = `
            <div class="placeholder">
                <div class="placeholder-icon">❌</div>
                <div class="placeholder-text">Analysis Failed</div>
                <div class="placeholder-hint">${error.message}</div>
            </div>
        `;
    }
}

// Display analysis result
function displayResult(result) {
    const resultContainer = document.getElementById('result-container');
    const isAttack = result.prediction !== "normal";
    const inputData = result.inputData || {};
    
    // Determine attack type based on input features and SHAP analysis
    let attackType = 'attack';
    if (!isAttack) {
        attackType = 'normal';
    } else {
        // First, check input data characteristics
        // DOS: High SYN error rates, connection flooding, S0/REJ flags
        if ((inputData.serror_rate >= 0.8 || inputData.srv_serror_rate >= 0.8) ||
            (inputData.flag === 'S0' && inputData.count > 50) ||
            (inputData.flag === 'REJ' && inputData.serror_rate > 0.5)) {
            attackType = 'dos';
        }
        // Probe: ICMP protocol, small packets, port scanning patterns
        else if (inputData.protocol_type === 'icmp' || 
                 (inputData.service === 'eco_i' && inputData.protocol_type === 'icmp') ||
                 (inputData.dst_host_same_src_port_rate > 0.8 && inputData.src_bytes < 100)) {
            attackType = 'probe';
        }
        // R2L: Failed logins, telnet/ftp with suspicious patterns, guest login
        else if (inputData.num_failed_logins > 0 ||
                 (inputData.hot > 2 && ['telnet', 'ftp', 'login'].includes(inputData.service)) ||
                 (inputData.is_guest_login == 1 && inputData.hot > 0)) {
            attackType = 'r2l';
        }
        // U2R: Root shell, su attempts, privilege indicators
        else if (inputData.root_shell == 1 || inputData.su_attempted == 1 || 
                 inputData.num_root > 0 || inputData.num_shells > 0) {
            attackType = 'u2r';
        }
        // Fallback to SHAP-based detection
        else {
            const topFeatures = result.explanation?.top_factors || [];
            const featureNames = topFeatures.map(f => f.feature.toLowerCase());
            const featureStr = featureNames.join(' ');
            
            if (featureStr.includes('serror') || featureStr.includes('syn')) {
                attackType = 'dos';
            } else if (featureStr.includes('protocol') || featureStr.includes('icmp')) {
                attackType = 'probe';
            } else if (featureStr.includes('failed') || featureStr.includes('hot')) {
                attackType = 'r2l';
            } else if (featureStr.includes('root') || featureStr.includes('shell')) {
                attackType = 'u2r';
            }
        }
    }
    
    // Get risk level info using attack_probability
    const riskInfo = getRiskInfo(result.attack_probability || 0);
    
    // Get recommendations based on detected attack type
    const recData = recommendations[attackType] || recommendations.attack;
    
    // Top features from SHAP explanation
    const topFeatures = result.explanation?.top_factors || [];
    
    // Attack type display mapping
    const attackTypeLabels = {
        'normal': 'Normal Traffic',
        'dos': 'DoS Attack Detected',
        'probe': 'Probe/Scan Detected',
        'r2l': 'R2L Attack Detected',
        'u2r': 'U2R Attack Detected',
        'attack': 'Attack Detected'
    };
    
    resultContainer.innerHTML = `
        <div class="result-header">
            <div class="result-status">
                <span class="result-icon">${isAttack ? '🚨' : '✅'}</span>
                <span class="result-label" style="color: ${isAttack ? '#ef4444' : '#10b981'}">
                    ${attackTypeLabels[attackType] || 'Attack Detected'}
                </span>
            </div>
            <span class="result-badge ${riskInfo.class}">${riskInfo.label}</span>
        </div>
        
        <div class="metrics-row">
            <div class="metric-card">
                <div class="metric-value" style="color: ${isAttack ? '#ef4444' : '#10b981'}">
                    ${((result.confidence || 0) * 100).toFixed(1)}%
                </div>
                <div class="metric-label">Confidence</div>
            </div>
            <div class="metric-card">
                <div class="metric-value" style="color: ${riskInfo.color}">
                    ${((result.attack_probability || 0) * 100).toFixed(1)}%
                </div>
                <div class="metric-label">Attack Probability</div>
            </div>
            <div class="metric-card">
                <div class="metric-value">${result.inference_time_ms?.toFixed(0) || 'N/A'}ms</div>
                <div class="metric-label">Latency</div>
            </div>
        </div>
        
        ${topFeatures.length > 0 ? `
            <div class="section-title">Key Contributing Factors</div>
            <div class="factors-list">
                ${topFeatures.slice(0, 5).map(f => `
                    <div class="factor-item">
                        <span class="factor-arrow ${f.shap_value > 0 ? 'up' : 'down'}">
                            ${f.shap_value > 0 ? '↑' : '↓'}
                        </span>
                        <span class="factor-name">${formatFeatureName(f.feature)}</span>
                        <span class="factor-value">${f.importance.toFixed(3)}</span>
                    </div>
                `).join('')}
            </div>
        ` : ''}
        
        <div class="recommendation-box ${recData.type}">
            <div class="rec-header">${recData.header}</div>
            <ul class="rec-list">
                ${recData.items.map(item => `<li>${item}</li>`).join('')}
            </ul>
        </div>
    `;
}

// Get risk level info
function getRiskInfo(score) {
    if (score >= 0.9) return { label: 'CRITICAL', class: 'risk-critical', color: '#ef4444' };
    if (score >= 0.7) return { label: 'HIGH', class: 'risk-high', color: '#ea580c' };
    if (score >= 0.5) return { label: 'MEDIUM', class: 'risk-medium', color: '#f59e0b' };
    if (score >= 0.3) return { label: 'LOW', class: 'risk-low', color: '#0891b2' };
    return { label: 'MINIMAL', class: 'risk-minimal', color: '#10b981' };
}

// Format feature name for display
function formatFeatureName(name) {
    return name
        .replace(/_/g, ' ')
        .replace(/\b\w/g, c => c.toUpperCase())
        .replace('Dst Host', 'Dest Host')
        .replace('Srv', 'Service')
        .replace('Src', 'Source');
}

// Initialize app
document.addEventListener('DOMContentLoaded', () => {
    console.log('SecureNet AI initialized');
});
