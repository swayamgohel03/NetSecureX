/**
 * NetSecureX — Nmap Scanner Frontend
 * Validates scope, enforces authorization checkbox, and renders live output.
 */

document.addEventListener('DOMContentLoaded', () => {
    const scanForm = document.getElementById('scanForm');
    const targetInput = document.getElementById('targetInput');
    const authCheck = document.getElementById('authConfirmationCheck');
    const customPortGroup = document.getElementById('customPortGroup');
    const customPortsInput = document.getElementById('customPortsInput');
    const profileRadios = document.querySelectorAll('input[name="scanProfile"]');

    const startScanBtn = document.getElementById('startScanBtn');
    const scanErrorBox = document.getElementById('scanErrorBox');
    const scanLoading = document.getElementById('scanLoadingIndicator');
    const resultsMetaHeader = document.getElementById('resultsMetaHeader');
    const portsTableBody = document.getElementById('portsTableBody');
    const scanStatusBadge = document.getElementById('scanStatusBadge');
    
    const metaTarget = document.getElementById('metaTarget');
    const metaStatus = document.getElementById('metaStatus');
    const metaDuration = document.getElementById('metaDuration');
    const metaOpenCount = document.getElementById('metaOpenCount');

    const assessmentActionContainer = document.getElementById('assessmentActionContainer');
    const savedScanId = document.getElementById('savedScanId');
    const viewAssessmentBtn = document.getElementById('viewAssessmentBtn');

    // Toggle custom port input visibility
    profileRadios.forEach(radio => {
        radio.addEventListener('change', () => {
            if (radio.value === 'custom') {
                customPortGroup.classList.remove('d-none');
            } else {
                customPortGroup.classList.add('d-none');
            }
        });
    });

    scanForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        scanErrorBox.classList.add('d-none');
        scanErrorBox.textContent = '';

        if (!authCheck.checked) {
            scanErrorBox.textContent = 'Mandatory Safety Rule: You must check the authorization confirmation box before scanning.';
            scanErrorBox.classList.remove('d-none');
            return;
        }

        const target = targetInput.value.trim();
        const selectedProfile = document.querySelector('input[name="scanProfile"]:checked').value;
        const customPorts = selectedProfile === 'custom' ? customPortsInput.value.trim() : '';

        // UI state for scanning
        startScanBtn.disabled = true;
        scanLoading.classList.remove('d-none');
        document.getElementById('resultsTableContainer').classList.add('d-none');
        resultsMetaHeader.classList.add('d-none');
        assessmentActionContainer.classList.add('d-none');
        scanStatusBadge.innerHTML = '<span class="badge bg-warning text-dark text-xs"><i class="bi bi-arrow-repeat spin me-1"></i> Scanning Target</span>';

        try {
            const resp = await fetch('/api/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    target: target,
                    scan_type: selectedProfile,
                    custom_ports: customPorts,
                    authorization_confirmed: true
                })
            });

            const data = await resp.json();

            if (!resp.ok || !data.success) {
                scanErrorBox.textContent = data.error || 'Scan failed to complete.';
                scanErrorBox.classList.remove('d-none');
                scanStatusBadge.innerHTML = '<span class="badge bg-danger text-xs">Scan Failed</span>';
                return;
            }

            renderResults(data);

        } catch (err) {
            scanErrorBox.textContent = 'Network or backend execution error: ' + err.message;
            scanErrorBox.classList.remove('d-none');
            scanStatusBadge.innerHTML = '<span class="badge bg-danger text-xs">Error</span>';
        } finally {
            startScanBtn.disabled = false;
            scanLoading.classList.add('d-none');
            document.getElementById('resultsTableContainer').classList.remove('d-none');
        }
    });

    function renderResults(data) {
        scanStatusBadge.innerHTML = '<span class="badge bg-success text-xs"><i class="bi bi-check2-circle me-1"></i> Scan Completed</span>';
        
        metaTarget.textContent = data.target;
        metaStatus.textContent = (data.hosts && data.hosts[0]) ? data.hosts[0].status.toUpperCase() : 'UP';
        metaDuration.textContent = data.duration;
        metaOpenCount.textContent = data.open_port_count;
        resultsMetaHeader.classList.remove('d-none');

        if (data.ports && data.ports.length > 0) {
            let rowsHtml = '';
            data.ports.forEach(p => {
                let badgeClass = 'badge-closed';
                if (p.state === 'open') badgeClass = 'badge-open';
                else if (p.state === 'filtered') badgeClass = 'badge-filtered';

                const prodVer = [p.product, p.version, p.extra_info].filter(Boolean).join(' ') || '<span class="text-muted">Unidentified</span>';

                rowsHtml += `
                    <tr>
                        <td class="font-monospace fw-bold text-cyan">${p.port_number}</td>
                        <td class="font-monospace text-xs">${p.protocol}</td>
                        <td><span class="badge ${badgeClass} text-uppercase font-monospace text-xs">${p.state}</span></td>
                        <td class="text-light fw-medium">${p.service_name}</td>
                        <td class="text-xs font-monospace text-muted">${prodVer}</td>
                    </tr>
                `;
            });
            portsTableBody.innerHTML = rowsHtml;
        } else {
            portsTableBody.innerHTML = `
                <tr>
                    <td colspan="5" class="text-center py-4 text-muted text-xs">
                        <i class="bi bi-info-circle me-1"></i> No listening ports discovered in selected scope.
                    </td>
                </tr>
            `;
        }

        if (data.scan_id) {
            savedScanId.textContent = `#${data.scan_id}`;
            viewAssessmentBtn.href = `/report/${data.scan_id}`;
            assessmentActionContainer.classList.remove('d-none');
        }
    }
});
