const API_BASE = ''; // relative

let attackPatterns = [];
let activeThreats = [];

// Tab Switching
function switchTab(tabId) {
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    document.getElementById(`panel-${tabId}`).classList.add('active');
    document.getElementById(`tab-${tabId}`).classList.add('active');
}

// Format numbers
function fmt(num) { return num.toLocaleString(); }

// ─── Data Loading ────────────────────────────────────────────────────────
async function loadData() {
    try {
        const batchRes = await fetch(`${API_BASE}/api/batch/stats`);
        if (batchRes.ok) {
            const data = await batchRes.json();
            
            // Stats
            document.getElementById('st-total').textContent = fmt(data.volume_by_threat?.reduce((acc, curr) => acc + curr.event_count, 0) || 0);
            
            const mal = data.volume_by_threat?.find(v => v.threat_label === 'malicious')?.event_count || 0;
            const sus = data.volume_by_threat?.find(v => v.threat_label === 'suspicious')?.event_count || 0;
            
            document.getElementById('st-malicious').textContent = fmt(mal);
            document.getElementById('st-suspicious').textContent = fmt(sus);
            
            // Attack Patterns
            attackPatterns = data.attack_patterns || [];
            document.getElementById('st-patterns').textContent = fmt(attackPatterns.length);
            
            renderAttackPatterns();
        }
        
        await fetchSpeedAlerts();
    } catch(e) {
        console.error("Failed to load data:", e);
    }
}

async function fetchSpeedAlerts() {
    try {
        const speedRes = await fetch(`${API_BASE}/api/speed/alerts`);
        if (speedRes.ok) {
            const data = await speedRes.json();
            activeThreats = data.threats || [];
            document.getElementById('st-active').textContent = fmt(activeThreats.length);
            renderActiveThreats();
        }
    } catch(e) {
        console.error("Failed to fetch speed alerts:", e);
    }
}
setInterval(fetchSpeedAlerts, 15000);

// ─── Rendering & Filtering ────────────────────────────────────────────────
function renderAttackPatterns() {
    const filter = document.getElementById('filter-patterns').value;
    let filtered = attackPatterns;
    
    if (filter !== 'all') {
        filtered = attackPatterns.filter(p => p.threat_label === filter);
    }
    
    const tbody = document.getElementById('tbl-patterns-body');
    tbody.innerHTML = filtered.slice(0, 50).map((d, i) => `
        <tr>
            <td style="color:var(--text-muted)">${i+1}</td>
            <td style="color:var(--text-link)">${d.source_ip}</td>
            <td title="${d.request_path}" style="max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${d.request_path}</td>
            <td><span class="badge ${d.threat_label === 'malicious' ? 'critical' : 'high'}">${d.threat_label}</span></td>
            <td style="color:var(--color-critical)">${fmt(Number(d.pattern_frequency))}</td>
        </tr>
    `).join('');
}

function renderActiveThreats() {
    const filter = document.getElementById('filter-active').value;
    let filtered = activeThreats;
    
    if (filter !== 'all') {
        // Active threats array has attack_types (e.g. ["BRUTE_FORCE"])
        filtered = activeThreats.filter(t => t.attack_types && t.attack_types.includes(filter));
    }
    
    const tbody = document.getElementById('tbl-active-body');
    tbody.innerHTML = filtered.slice(0, 20).map(d => {
        const score = Number(d.threat_score || 0);
        let color = 'var(--color-low)';
        if (score >= 90) color = 'var(--color-critical)';
        else if (score >= 70) color = 'var(--color-high)';
        
        const types = (d.attack_types || []).join(', ');
        
        return `
        <tr>
            <td style="color:var(--text-link)">${d.ip}</td>
            <td>
                <div class="score-bar-container">
                    <span style="color:${color};width:25px;">${score}</span>
                    <div class="score-bar-track">
                        <div class="score-bar-fill" style="width:${score}%;background:${color}"></div>
                    </div>
                </div>
            </td>
            <td>${types}</td>
            <td>${fmt(d.count || 0)}</td>
            <td style="color:var(--text-muted)">${d.last_seen ? new Date(d.last_seen).toLocaleTimeString() : '—'}</td>
        </tr>`;
    }).join('');
}

// ─── Backend Control & Terminal ──────────────────────────────────────────
let sse = null;
function initSSE() {
    if (sse) return;
    sse = new EventSource(`${API_BASE}/api/backend/stream`);
    
    sse.onmessage = (e) => {
        const d = JSON.parse(e.data);
        const term = document.getElementById('be-terminal');
        if(!term) return;
        
        const line = document.createElement('div');
        if (d.type === 'err') line.className = 't-err';
        else if (d.type === 'sys') line.className = 't-warn';
        else if (d.type === 'info') line.className = 't-info';
        else if (d.type === 'ok') line.className = 't-ok';
        
        line.innerHTML = `<span class="t-time">${d.ts || new Date().toLocaleTimeString()}</span> ${d.text}`;
        term.appendChild(line);
        term.scrollTop = term.scrollHeight;
    };

    sse.addEventListener('step', (e) => {
        fetch(`${API_BASE}/api/backend/status`).then(r=>r.json()).then(data => {
            if (!data.running) {
                document.getElementById('launch-btn').disabled = false;
                document.getElementById('train-btn').disabled = false;
            }
        });
    });
}

function launchSystem() {
    fetch(`${API_BASE}/api/backend/launch`, {method: 'POST'});
    document.getElementById('launch-btn').disabled = true;
    document.getElementById('be-terminal').innerHTML = '';
}

function trainAI() {
    fetch(`${API_BASE}/api/backend/train-ai`, {method: 'POST'});
    document.getElementById('train-btn').disabled = true;
    document.getElementById('be-terminal').innerHTML = '';
}

// ─── Init ───────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
    loadData();
    initSSE();
    
    document.getElementById('filter-patterns').addEventListener('change', renderAttackPatterns);
    document.getElementById('filter-active').addEventListener('change', renderActiveThreats);
});
