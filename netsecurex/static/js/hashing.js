/**
 * NetSecureX — Cryptographic Hash Generator Frontend
 */

document.addEventListener('DOMContentLoaded', () => {
    const input = document.getElementById('hashInputText');
    const charCount = document.getElementById('charCount');
    const clearBtn = document.getElementById('clearHashText');
    const copyBtns = document.querySelectorAll('.copy-btn');

    let debounce = null;
    input.addEventListener('input', () => {
        charCount.textContent = new TextEncoder().encode(input.value).length;
        clearTimeout(debounce);
        debounce = setTimeout(() => {
            updateHashes(input.value);
        }, 120);
    });

    if (clearBtn) {
        clearBtn.addEventListener('click', () => {
            input.value = '';
            charCount.textContent = '0';
            updateHashes('');
        });
    }

    copyBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const targetId = btn.getAttribute('data-target');
            const targetInput = document.getElementById(targetId);
            if (targetInput) {
                navigator.clipboard.writeText(targetInput.value).then(() => {
                    const originalHtml = btn.innerHTML;
                    btn.innerHTML = '<i class="bi bi-check2 text-success"></i>';
                    setTimeout(() => {
                        btn.innerHTML = originalHtml;
                    }, 1500);
                });
            }
        });
    });

    async function updateHashes(text) {
        try {
            const resp = await fetch('/api/generate-hash', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ text: text })
            });

            if (!resp.ok) return;
            const data = await resp.json();

            data.results.forEach(item => {
                const el = document.getElementById(`hash-${item.algorithm}`);
                if (el) {
                    el.value = item.hash;
                }
            });
        } catch (err) {
            console.error('Hash calculation error:', err);
        }
    }
});
