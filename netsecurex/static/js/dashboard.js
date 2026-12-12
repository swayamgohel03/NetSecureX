/**
 * NetSecureX — Dashboard Chart.js Visualizations
 * Uses real metrics from SQLite database.
 */

let riskChartInstance = null;
let portChartInstance = null;

function initDashboardCharts(stats) {
    const riskCanvas = document.getElementById('riskDistributionChart');
    const portCanvas = document.getElementById('portStatusChart');

    if (riskCanvas) {
        const ctx = riskCanvas.getContext('2d');
        const hasRiskData = (stats.high + stats.medium + stats.low + stats.info) > 0;

        riskChartInstance = new Chart(ctx, {
            type: 'doughnut',
            data: {
                labels: ['High Risk', 'Medium Risk', 'Low Risk', 'Informational'],
                datasets: [{
                    data: hasRiskData ? [stats.high, stats.medium, stats.low, stats.info] : [0, 0, 0, 1],
                    backgroundColor: [
                        '#ef4444', // Rose/Red
                        '#f59e0b', // Amber
                        '#06b6d4', // Cyan
                        '#64748b'  // Slate
                    ],
                    borderColor: '#111827',
                    borderWidth: 2,
                    hoverOffset: 6
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                plugins: {
                    legend: {
                        position: 'bottom',
                        labels: {
                            color: '#94a3b8',
                            boxWidth: 12,
                            font: { family: 'Plus Jakarta Sans', size: 12 }
                        }
                    },
                    tooltip: {
                        backgroundColor: '#1f2937',
                        titleColor: '#ffffff',
                        bodyColor: '#cbd5e1',
                        borderColor: '#374151',
                        borderWidth: 1
                    }
                },
                cutout: '70%'
            }
        });
    }

    if (portCanvas) {
        const ctx = portCanvas.getContext('2d');
        const hasPortData = (stats.ports_open + stats.ports_closed + stats.ports_filtered) > 0;

        portChartInstance = new Chart(ctx, {
            type: 'bar',
            data: {
                labels: ['Open Ports', 'Closed Ports', 'Filtered Ports'],
                datasets: [{
                    label: 'Socket Count',
                    data: hasPortData ? [stats.ports_open, stats.ports_closed, stats.ports_filtered] : [0, 0, 0],
                    backgroundColor: [
                        'rgba(16, 185, 129, 0.7)', // Emerald
                        'rgba(239, 68, 68, 0.7)',  // Red
                        'rgba(245, 158, 11, 0.7)'  // Amber
                    ],
                    borderColor: [
                        '#10b981',
                        '#ef4444',
                        '#f59e0b'
                    ],
                    borderWidth: 1,
                    borderRadius: 6
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    x: {
                        grid: { display: false },
                        ticks: { color: '#94a3b8', font: { family: 'Plus Jakarta Sans' } }
                    },
                    y: {
                        beginAtZero: true,
                        grid: { color: 'rgba(255, 255, 255, 0.05)' },
                        ticks: { color: '#94a3b8', stepSize: 1 }
                    }
                },
                plugins: {
                    legend: { display: false },
                    tooltip: {
                        backgroundColor: '#1f2937',
                        borderColor: '#374151',
                        borderWidth: 1
                    }
                }
            }
        });
    }
}
