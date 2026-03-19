let gaugeChart = null;
let debounceTimer = null;

document.addEventListener('DOMContentLoaded', () => {
    const pwInput = document.getElementById('passwordInput');
    const toggleBtn = document.getElementById('toggleVisibility');
    const eyeIcon = document.getElementById('eyeIcon');
    const form = document.getElementById('analyzeForm');
    const analyzeBtn = document.getElementById('analyzeBtn');
    const btnText = document.getElementById('btnText');
    const btnLoader = document.getElementById('btnLoader');

    if (toggleBtn && pwInput) {
        toggleBtn.addEventListener('click', () => {
            const isPassword = pwInput.type === 'password';
            pwInput.type = isPassword ? 'text' : 'password';
            eyeIcon.className = isPassword ? 'fas fa-eye-slash' : 'fas fa-eye';
        });
    }

    
    if (pwInput) {
        pwInput.addEventListener('input', () => {
            clearTimeout(debounceTimer);
            const val = pwInput.value;
            updateLiveMeter(val);
        });
    }

    if (form) {
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const password = pwInput.value;
            if (!password) return;

            setLoading(true);
            try {
                const res = await fetch(form.action, {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-Requested-With': 'XMLHttpRequest',
                        'X-CSRFToken': getCookie('csrftoken'),
                    },
                    body: JSON.stringify({ password }),
                });
                const data = await res.json();
                if (res.ok) {
                    renderResults(data);
                } else {
                    alert('Error: ' + (data.error || 'Analysis failed'));
                }
            } catch (err) {
                alert('Network error: ' + err.message);
            } finally {
                setLoading(false);
            }
        });
    }

  
    if (window.serverResult) {
        renderResults(window.serverResult);
    }
});

function updateLiveMeter(password) {
    const bar = document.getElementById('strengthBar');
    const label = document.getElementById('strengthLabel');
    const entropyText = document.getElementById('entropyText');

    if (!bar || !label) return;

    const len = password.length;
    const hasUpper = /[A-Z]/.test(password);
    const hasLower = /[a-z]/.test(password);
    const hasDigit = /\d/.test(password);
    const hasSymbol = /[^a-zA-Z0-9]/.test(password);

    // Update requirements
    setReq('req-length', len >= 12);
    setReq('req-upper', hasUpper);
    setReq('req-lower', hasLower);
    setReq('req-digit', hasDigit);
    setReq('req-symbol', hasSymbol);

    if (!password) {
        bar.style.width = '0%';
        label.textContent = 'Enter a password above';
        if (entropyText) entropyText.textContent = '';
        return;
    }

    // Quick entropy estimate
    let charsetSize = 0;
    if (hasLower) charsetSize += 26;
    if (hasUpper) charsetSize += 26;
    if (hasDigit) charsetSize += 10;
    if (hasSymbol) charsetSize += 32;
    if (charsetSize === 0) charsetSize = 1;
    const entropy = Math.round(len * Math.log2(charsetSize));
    if (entropyText) entropyText.textContent = `~${entropy} bits`;

    // Quick score
    let score = 0;
    if (len >= 8) score += 10;
    if (len >= 12) score += 15;
    if (len >= 16) score += 15;
    if (hasUpper) score += 10;
    if (hasLower) score += 10;
    if (hasDigit) score += 10;
    if (hasSymbol) score += 15;
    if (len >= 20 && hasUpper && hasLower && hasDigit && hasSymbol) score += 15;
    score = Math.min(score, 100);

    const { color, text } = scoreToStrength(score);
    bar.style.width = score + '%';
    bar.style.backgroundColor = color;
    label.textContent = text;
    label.style.color = color;
}

function setReq(id, met) {
    const el = document.getElementById(id);
    if (!el) return;
    if (met) {
        el.classList.add('met');
        el.querySelector('i').className = 'fas fa-circle-check';
    } else {
        el.classList.remove('met');
        el.querySelector('i').className = 'fas fa-circle-xmark';
    }
}

function scoreToStrength(score) {
    if (score >= 85) return { color: '#00d4ff', text: 'Excellent' };
    if (score >= 70) return { color: '#00ff88', text: 'Strong' };
    if (score >= 55) return { color: '#88ff00', text: 'Good' };
    if (score >= 35) return { color: '#ffcc00', text: 'Fair' };
    if (score >= 15) return { color: '#ff8800', text: 'Weak' };
    return { color: '#ff2244', text: 'Critical' };
}

// ── Render Full Analysis Results ────────────────────
function renderResults(data) {
    const placeholder = document.getElementById('resultsPlaceholder');
    const content = document.getElementById('resultsContent');
    if (!content) return;

    if (placeholder) placeholder.classList.add('hidden');
    content.classList.remove('hidden');

    const score = data.zero_trust_score || 0;
    const { color } = scoreToStrength(score);

    // Score gauge
    renderGauge(score, color);

    // Score number animation
    animateNumber('gaugeScore', score);

    // Risk badge
    const riskBadge = document.getElementById('riskBadge');
    if (riskBadge) {
        riskBadge.textContent = data.risk_level || '—';
        riskBadge.style.color = color;
        riskBadge.style.borderColor = color + '55';
        riskBadge.style.background = color + '15';
    }

    // Strength label
    setText('strengthDisplay', (data.strength_label || '—').toUpperCase());
    const sd = document.getElementById('strengthDisplay');
    if (sd) sd.style.color = color;

    // Metadata
    setText('crackTime', data.crack_time_display || '—');
    setText('pwLength', data.password_length || '—');
    setText('entropyBits', data.entropy_bits != null ? data.entropy_bits : '—');
    setText('analysisTime', data.analysis_time_ms || '—');

    // Breach status
    renderBreachCard(data);

    // Character composition
    setComp('comp-upper', data.has_uppercase);
    setComp('comp-lower', data.has_lowercase);
    setComp('comp-digit', data.has_digits);
    setComp('comp-symbol', data.has_symbols);

    // Warnings
    const warningsCard = document.getElementById('warningsCard');
    const warningsList = document.getElementById('warningsList');
    if (warningsList && data.warnings && data.warnings.length > 0) {
        warningsList.innerHTML = data.warnings.map(w => `<li><i class="fas fa-exclamation-triangle"></i>${w}</li>`).join('');
        if (warningsCard) warningsCard.classList.remove('hidden');
    } else if (warningsCard) {
        warningsCard.classList.add('hidden');
    }

    // Suggestions
    const suggList = document.getElementById('suggestionsList');
    if (suggList && data.suggestions) {
        suggList.innerHTML = data.suggestions.map(s => `<li><i class="fas fa-arrow-right"></i>${s}</li>`).join('');
    }

    // Scroll to results
    content.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function renderGauge(score, color) {
    const canvas = document.getElementById('scoreGauge');
    if (!canvas) return;
    if (gaugeChart) { gaugeChart.destroy(); }

    gaugeChart = new Chart(canvas, {
        type: 'doughnut',
        data: {
            datasets: [{
                data: [score, 100 - score],
                backgroundColor: [color, 'rgba(255,255,255,0.05)'],
                borderWidth: 0,
                circumference: 270,
                rotation: -135,
            }]
        },
        options: {
            responsive: false,
            cutout: '78%',
            plugins: { legend: { display: false }, tooltip: { enabled: false } },
            animation: { animateRotate: true, duration: 1000 }
        }
    });
}

function renderBreachCard(data) {
    const icon = document.getElementById('breachIcon');
    const title = document.getElementById('breachTitle');
    const desc = document.getElementById('breachDesc');
    const card = document.getElementById('breachCard');

    if (!icon || !title || !desc) return;

    if (!data.hibp_api_available) {
        icon.className = 'breach-icon';
        icon.style.background = 'rgba(255,204,0,0.1)';
        icon.innerHTML = '<i class="fas fa-triangle-exclamation" style="color:#ffcc00"></i>';
        title.textContent = 'HaveIBeenPwned Unavailable';
        desc.textContent = 'Could not reach breach database — check your internet connection.';
    } else if (data.is_breached) {
        card.style.borderColor = 'rgba(255,34,68,0.4)';
        card.style.background = 'rgba(255,34,68,0.08)';
        icon.className = 'breach-icon danger';
        icon.innerHTML = '<i class="fas fa-skull"></i>';
        title.textContent = `⚠ BREACHED — Found ${data.breach_count.toLocaleString()} times`;
        title.style.color = '#ff2244';
        desc.textContent = 'This exact password has been exposed in known data breaches. Change it immediately and never use it again.';
    } else {
        card.style.borderColor = 'rgba(0,255,136,0.3)';
        card.style.background = 'rgba(0,255,136,0.05)';
        icon.className = 'breach-icon';
        icon.innerHTML = '<i class="fas fa-shield-halved"></i>';
        title.textContent = '✓ Not Found in Known Breaches';
        title.style.color = '#00ff88';
        desc.textContent = 'Great news! This password was not found in the HaveIBeenPwned database of known data breaches.';
    }
}

function setComp(id, active) {
    const el = document.getElementById(id);
    if (!el) return;
    if (active) {
        el.classList.add('active');
        el.querySelector('.comp-status').innerHTML = '<i class="fas fa-check"></i>';
    } else {
        el.classList.remove('active');
        el.querySelector('.comp-status').innerHTML = '<i class="fas fa-xmark"></i>';
    }
}

// ── Helper functions ────────────────────────────────
function setText(id, value) {
    const el = document.getElementById(id);
    if (el) el.textContent = value;
}

function animateNumber(id, target) {
    const el = document.getElementById(id);
    if (!el) return;
    let current = 0;
    const step = Math.max(1, Math.ceil(target / 40));
    const timer = setInterval(() => {
        current = Math.min(current + step, target);
        el.textContent = current;
        if (current >= target) clearInterval(timer);
    }, 20);
}

function setLoading(loading) {
    const btn = document.getElementById('analyzeBtn');
    const text = document.getElementById('btnText');
    const loader = document.getElementById('btnLoader');
    if (!btn) return;
    btn.disabled = loading;
    if (text) text.style.display = loading ? 'none' : '';
    if (loader) loader.classList.toggle('hidden', !loading);
}

function getCookie(name) {
    const cookies = document.cookie.split(';');
    for (const c of cookies) {
        const [k, v] = c.trim().split('=');
        if (k === name) return decodeURIComponent(v);
    }
    return '';
}
