/**
 * NetSecureX — Password Strength Analyzer Frontend
 * Real-time analysis with zero storage.
 */

document.addEventListener('DOMContentLoaded', () => {
    const passwordInput = document.getElementById('passwordInput');
    const toggleBtn = document.getElementById('togglePasswordVisibility');
    const toggleEyeIcon = document.getElementById('toggleEyeIcon');
    const clearBtn = document.getElementById('clearPasswordBtn');
    
    const progressBar = document.getElementById('strengthProgressBar');
    const scoreVal = document.getElementById('strengthScoreVal');
    const entropyVal = document.getElementById('entropyBitsVal');
    const categoryBadge = document.getElementById('strengthCategoryBadge');
    const suggestionsContainer = document.getElementById('suggestionsContainer');

    const checkLength = document.getElementById('check-length');
    const checkUpper = document.getElementById('check-upper');
    const checkLower = document.getElementById('check-lower');
    const checkDigits = document.getElementById('check-digits');
    const checkSpecial = document.getElementById('check-special');
    const checkRepeats = document.getElementById('check-repeats');

    const countUpper = document.getElementById('countUpper');
    const countLower = document.getElementById('countLower');
    const countDigits = document.getElementById('countDigits');
    const countSpecial = document.getElementById('countSpecial');

    if (toggleBtn) {
        toggleBtn.addEventListener('click', () => {
            if (passwordInput.type === 'password') {
                passwordInput.type = 'text';
                toggleEyeIcon.classList.replace('bi-eye', 'bi-eye-slash');
            } else {
                passwordInput.type = 'password';
                toggleEyeIcon.classList.replace('bi-eye-slash', 'bi-eye');
            }
        });
    }

    if (clearBtn) {
        clearBtn.addEventListener('click', () => {
            passwordInput.value = '';
            runAnalysis('');
        });
    }

    let debounceTimer = null;
    passwordInput.addEventListener('input', (e) => {
        clearTimeout(debounceTimer);
        debounceTimer = setTimeout(() => {
            runAnalysis(e.target.value);
        }, 150);
    });

    async function runAnalysis(pw) {
        if (!pw) {
            resetView();
            return;
        }

        try {
            const resp = await fetch('/api/analyze-password', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ password: pw })
            });

            if (!resp.ok) return;
            const data = await resp.json();
            updateUI(data);
        } catch (err) {
            console.error('Password analysis error:', err);
        }
    }

    function resetView() {
        progressBar.style.width = '0%';
        progressBar.className = 'progress-bar bg-secondary';
        scoreVal.textContent = '0';
        entropyVal.textContent = '0';
        categoryBadge.textContent = 'NO INPUT';
        categoryBadge.className = 'badge bg-secondary font-monospace fw-bold';
        
        countUpper.textContent = '0';
        countLower.textContent = '0';
        countDigits.textContent = '0';
        countSpecial.textContent = '0';

        [checkLength, checkUpper, checkLower, checkDigits, checkSpecial, checkRepeats].forEach(el => {
            el.className = 'text-muted';
            el.querySelector('i').className = 'bi bi-dash-circle me-1';
        });

        suggestionsContainer.innerHTML = `
            <div class="alert alert-secondary text-sm mb-0">
                <i class="bi bi-info-circle me-1"></i> Enter a password to receive defensive security suggestions and audit results.
            </div>`;
    }

    function updateUI(data) {
        const score = data.score;
        progressBar.style.width = `${score}%`;
        scoreVal.textContent = score;
        entropyVal.textContent = data.entropy_bits;
        categoryBadge.textContent = data.category;

        // Badge colors
        let colorClass = 'bg-danger';
        if (data.category === 'VERY WEAK') colorClass = 'bg-danger';
        else if (data.category === 'WEAK') colorClass = 'bg-warning text-dark';
        else if (data.category === 'MEDIUM') colorClass = 'bg-info text-dark';
        else if (data.category === 'STRONG') colorClass = 'bg-primary';
        else if (data.category === 'VERY STRONG') colorClass = 'bg-success';

        categoryBadge.className = `badge font-monospace fw-bold ${colorClass}`;
        progressBar.className = `progress-bar progress-bar-striped ${colorClass}`;

        // Update counts
        countUpper.textContent = data.char_diversity.uppercase_count;
        countLower.textContent = data.char_diversity.lowercase_count;
        countDigits.textContent = data.char_diversity.number_count;
        countSpecial.textContent = data.char_diversity.special_count;

        // Update checklist
        setChecklist(checkLength, data.length >= 12);
        setChecklist(checkUpper, data.has_uppercase);
        setChecklist(checkLower, data.has_lowercase);
        setChecklist(checkDigits, data.has_numbers);
        setChecklist(checkSpecial, data.has_special);
        setChecklist(checkRepeats, !data.has_repeated && !data.has_sequential);

        // Update Suggestions
        if (data.suggestions && data.suggestions.length > 0) {
            let html = '<div class="list-group list-group-flush">';
            data.suggestions.forEach(s => {
                const isGood = s.includes('Excellent');
                html += `
                    <div class="list-group-item bg-transparent text-sm px-0 py-2 border-secondary-subtle ${isGood ? 'text-success' : 'text-light'}">
                        <i class="bi ${isGood ? 'bi-check2-circle text-success' : 'bi-arrow-right-circle text-warning'} me-2"></i> ${s}
                    </div>`;
            });
            html += '</div>';
            suggestionsContainer.innerHTML = html;
        }
    }

    function setChecklist(el, isValid) {
        if (isValid) {
            el.className = 'text-success fw-medium';
            el.querySelector('i').className = 'bi bi-check-circle-fill me-1 text-success';
        } else {
            el.className = 'text-muted';
            el.querySelector('i').className = 'bi bi-x-circle me-1 text-danger';
        }
    }
});
