// ===================================
// Configuration
// ===================================
const API_BASE_URL = 'http://localhost:5000';

// ===================================
// DOM Elements
// ===================================
// Tabs
const tabBtns = document.querySelectorAll('.tab-btn');
const urlTab = document.getElementById('url-tab');
const malwareTab = document.getElementById('malware-tab');
const apkTab = document.getElementById('apk-tab');

// URL Analysis
const urlInput = document.getElementById('urlInput');
const analyzeUrlBtn = document.getElementById('analyzeUrlBtn');

// Malware Analysis
const malwareUploadArea = document.getElementById('malwareUploadArea');
const malwareFileInput = document.getElementById('malwareFileInput');
const malwareFilePreview = document.getElementById('malwareFilePreview');
const malwareFileName = document.getElementById('malwareFileName');
const malwareFileSize = document.getElementById('malwareFileSize');
const removeMalwareFile = document.getElementById('removeMalwareFile');
const analyzeMalwareBtn = document.getElementById('analyzeMalwareBtn');

// APK Analysis
const apkUploadArea = document.getElementById('apkUploadArea');
const apkFileInput = document.getElementById('apkFileInput');
const apkFilePreview = document.getElementById('apkFilePreview');
const apkFileName = document.getElementById('apkFileName');
const apkFileSize = document.getElementById('apkFileSize');
const removeApkFile = document.getElementById('removeApkFile');
const analyzeApkBtn = document.getElementById('analyzeApkBtn');

// Results
const resultsSection = document.getElementById('resultsSection');
const resultTypeBadge = document.getElementById('resultTypeBadge');
const analyzedItem = document.getElementById('analyzedItem');
const riskScore = document.getElementById('riskScore');
const scoreRingProgress = document.getElementById('scoreRingProgress');
const threatLevel = document.getElementById('threatLevel');
const threatBadge = document.getElementById('threatBadge');
const threatReasons = document.getElementById('threatReasons');
const analyzeAnotherBtn = document.getElementById('analyzeAnotherBtn');
const downloadReportBtn = document.getElementById('downloadReportBtn');

// Stats
const urlCount = document.getElementById('urlCount');
const fileCount = document.getElementById('fileCount');
const apkCount = document.getElementById('apkCount');

// State
let currentAnalysisType = 'url';
let currentFile = null;
let currentResults = null;

// ===================================
// Tab Switching
// ===================================
tabBtns.forEach(btn => {
    btn.addEventListener('click', () => {
        const tabType = btn.getAttribute('data-tab');
        switchTab(tabType);
    });
});

function switchTab(tabType) {
    // Update buttons
    tabBtns.forEach(btn => btn.classList.remove('active'));
    document.querySelector(`[data-tab="${tabType}"]`).classList.add('active');
    
    // Update sections
    urlTab.classList.remove('active');
    malwareTab.classList.remove('active');
    apkTab.classList.remove('active');
    
    if (tabType === 'url') {
        urlTab.classList.add('active');
        currentAnalysisType = 'url';
    } else if (tabType === 'malware') {
        malwareTab.classList.add('active');
        currentAnalysisType = 'malware';
    } else if (tabType === 'apk') {
        apkTab.classList.add('active');
        currentAnalysisType = 'apk';
    }
    
    // Hide results when switching tabs
    resultsSection.classList.add('hidden');
}

// ===================================
// URL Analysis
// ===================================
analyzeUrlBtn.addEventListener('click', analyzeURL);

urlInput.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') analyzeURL();
});

async function analyzeURL() {
    const url = urlInput.value.trim();
    
    if (!url) {
        showError('Please enter a URL to analyze');
        return;
    }
    
    setLoadingState(analyzeUrlBtn, true);
    
    try {
        const response = await fetch(`${API_BASE_URL}/api/analyze-url`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url })
        });
        
        const data = await response.json();
        
        if (data.status === 'success') {
            currentResults = data;
            displayResults('URL Analysis', url, data);
            updateStats();
        } else {
            showError(data.error || 'Analysis failed');
        }
    } catch (error) {
        console.error('API Error:', error);
        showError('Unable to connect to API. Ensure server is running at ' + API_BASE_URL);
    } finally {
        setLoadingState(analyzeUrlBtn, false);
    }
}

// ===================================
// Malware File Analysis
// ===================================
malwareUploadArea.addEventListener('click', () => malwareFileInput.click());
malwareFileInput.addEventListener('change', handleMalwareFileSelect);
removeMalwareFile.addEventListener('click', clearMalwareFile);
analyzeMalwareBtn.addEventListener('click', analyzeMalwareFile);

// Drag and drop
malwareUploadArea.addEventListener('dragover', (e) => {
    e.preventDefault();
    malwareUploadArea.classList.add('dragover');
});

malwareUploadArea.addEventListener('dragleave', () => {
    malwareUploadArea.classList.remove('dragover');
});

malwareUploadArea.addEventListener('drop', (e) => {
    e.preventDefault();
    malwareUploadArea.classList.remove('dragover');
    
    if (e.dataTransfer.files.length) {
        malwareFileInput.files = e.dataTransfer.files;
        handleMalwareFileSelect();
    }
});

function handleMalwareFileSelect() {
    const file = malwareFileInput.files[0];
    if (!file) return;
    
    currentFile = file;
    malwareFileName.textContent = file.name;
    malwareFileSize.textContent = formatFileSize(file.size);
    
    malwareUploadArea.style.display = 'none';
    malwareFilePreview.style.display = 'flex';
    analyzeMalwareBtn.style.display = 'block';
}

function clearMalwareFile() {
    malwareFileInput.value = '';
    currentFile = null;
    malwareUploadArea.style.display = 'block';
    malwareFilePreview.style.display = 'none';
    analyzeMalwareBtn.style.display = 'none';
}

async function analyzeMalwareFile() {
    if (!currentFile) return;
    
    setLoadingState(analyzeMalwareBtn, true);
    
    try {
        const formData = new FormData();
        formData.append('file', currentFile);
        
        const response = await fetch(`${API_BASE_URL}/api/analyze-file`, {
            method: 'POST',
            body: formData
        });
        
        const data = await response.json();
        
        if (data.status === 'success') {
            currentResults = data;
            displayResults('Malware Analysis', currentFile.name, data);
            updateStats();
            clearMalwareFile();
        } else {
            showError(data.error || 'Analysis failed');
        }
    } catch (error) {
        console.error('API Error:', error);
        showError('Unable to connect to API. Ensure server is running');
    } finally {
        setLoadingState(analyzeMalwareBtn, false);
    }
}

// ===================================
// APK Analysis
// ===================================
apkUploadArea.addEventListener('click', () => apkFileInput.click());
apkFileInput.addEventListener('change', handleApkFileSelect);
removeApkFile.addEventListener('click', clearApkFile);
analyzeApkBtn.addEventListener('click', analyzeApkFile);

// Drag and drop
apkUploadArea.addEventListener('dragover', (e) => {
    e.preventDefault();
    apkUploadArea.classList.add('dragover');
});

apkUploadArea.addEventListener('dragleave', () => {
    apkUploadArea.classList.remove('dragover');
});

apkUploadArea.addEventListener('drop', (e) => {
    e.preventDefault();
    apkUploadArea.classList.remove('dragover');
    
    if (e.dataTransfer.files.length) {
        const file = e.dataTransfer.files[0];
        if (file.name.toLowerCase().endsWith('.apk')) {
            apkFileInput.files = e.dataTransfer.files;
            handleApkFileSelect();
        } else {
            showError('Please upload an APK file');
        }
    }
});

function handleApkFileSelect() {
    const file = apkFileInput.files[0];
    if (!file) return;
    
    if (!file.name.toLowerCase().endsWith('.apk')) {
        showError('Please select an APK file');
        apkFileInput.value = '';
        return;
    }
    
    currentFile = file;
    apkFileName.textContent = file.name;
    apkFileSize.textContent = formatFileSize(file.size);
    
    apkUploadArea.style.display = 'none';
    apkFilePreview.style.display = 'flex';
    analyzeApkBtn.style.display = 'block';
}

function clearApkFile() {
    apkFileInput.value = '';
    currentFile = null;
    apkUploadArea.style.display = 'block';
    apkFilePreview.style.display = 'none';
    analyzeApkBtn.style.display = 'none';
}

async function analyzeApkFile() {
    if (!currentFile) return;
    
    setLoadingState(analyzeApkBtn, true);
    
    try {
        const formData = new FormData();
        formData.append('file', currentFile);
        
        const response = await fetch(`${API_BASE_URL}/api/analyze-apk`, {
            method: 'POST',
            body: formData
        });
        
        const data = await response.json();
        
        if (data.status === 'success') {
            currentResults = data;
            displayResults('APK Security Analysis', currentFile.name, data);
            updateStats();
            clearApkFile();
        } else {
            showError(data.error || 'Analysis failed');
        }
    } catch (error) {
        console.error('API Error:', error);
        showError('Unable to connect to API. Ensure server is running');
    } finally {
        setLoadingState(analyzeApkBtn, false);
    }
}

// ===================================
// Display Results
// ===================================
function displayResults(type, item, data) {
    // Update type badge
    const icons = {
        'URL Analysis': 'fa-link',
        'Malware Analysis': 'fa-virus',
        'APK Security Analysis': 'fa-android'
    };
    
    resultTypeBadge.innerHTML = `
        <i class="fas ${icons[type]}"></i>
        <span>${type}</span>
    `;
    
    // Update analyzed item
    analyzedItem.innerHTML = `
        <strong>Analyzed:</strong> ${item}
        ${data.analysis_id ? `<br><small style="opacity: 0.7;">ID: ${data.analysis_id}</small>` : ''}
        ${data.file_hash ? `<br><small style="opacity: 0.7;">SHA-256: ${data.file_hash.substring(0, 16)}...</small>` : ''}
    `;
    
    // Animate score
    animateScore(data.score);
    
    // Update threat level
    threatLevel.textContent = data.level;
    updateThreatBadge(data.level);
    
    // Update progress ring
    updateProgressRing(data.score);
    
    // Display reasons
    displayReasons(data.reasons);
    
    // Show results
    resultsSection.classList.remove('hidden');
    
    setTimeout(() => {
        resultsSection.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    }, 100);
}

function animateScore(targetScore) {
    let currentScore = 0;
    const increment = targetScore / 50;
    const stepTime = 30;
    
    const counter = setInterval(() => {
        currentScore += increment;
        if (currentScore >= targetScore) {
            currentScore = targetScore;
            clearInterval(counter);
        }
        riskScore.textContent = Math.round(currentScore);
        updateScoreColor(Math.round(currentScore));
    }, stepTime);
}

function updateScoreColor(score) {
    if (score < 30) {
        riskScore.style.color = '#00ff88';
    } else if (score < 60) {
        riskScore.style.color = '#ff9500';
    } else {
        riskScore.style.color = '#ff3b3b';
    }
}

function updateProgressRing(score) {
    const circumference = 2 * Math.PI * 85;
    const offset = circumference - (score / 100) * circumference;
    
    scoreRingProgress.style.strokeDashoffset = offset;
    
    if (score < 30) {
        scoreRingProgress.style.stroke = '#00ff88';
    } else if (score < 60) {
        scoreRingProgress.style.stroke = '#ff9500';
    } else {
        scoreRingProgress.style.stroke = '#ff3b3b';
    }
}

function updateThreatBadge(level) {
    threatBadge.classList.remove('low', 'medium', 'high');
    
    if (level === 'Low Risk') {
        threatBadge.classList.add('low');
    } else if (level === 'Medium Risk') {
        threatBadge.classList.add('medium');
    } else {
        threatBadge.classList.add('high');
    }
}

function displayReasons(reasons) {
    threatReasons.innerHTML = '';
    
    reasons.forEach((reason, index) => {
        const reasonElement = document.createElement('div');
        reasonElement.className = 'threat-reason-item';
        
        if (reason.severity === 'high') {
            reasonElement.classList.add('high-severity');
        }
        
        reasonElement.style.animationDelay = `${index * 0.1}s`;
        
        const details = reason.details ? `<br><small style="opacity: 0.7;">${reason.details}</small>` : '';
        const category = reason.category ? `<span style="opacity: 0.6;">[${reason.category}]</span> ` : '';
        
        reasonElement.innerHTML = `
            <i class="fas ${reason.icon}"></i>
            <span>${category}${reason.text}${details}</span>
        `;
        
        threatReasons.appendChild(reasonElement);
    });
}

// ===================================
// Update Stats
// ===================================
async function updateStats() {
    try {
        const response = await fetch(`${API_BASE_URL}/api/stats`);
        const data = await response.json();
        
        if (data.status === 'success') {
            urlCount.textContent = data.statistics.urls_analyzed || 0;
            fileCount.textContent = data.statistics.files_analyzed || 0;
            apkCount.textContent = data.statistics.apks_analyzed || 0;
        }
    } catch (error) {
        console.error('Stats error:', error);
    }
}

// ===================================
// Reset Analysis
// ===================================
analyzeAnotherBtn.addEventListener('click', () => {
    resultsSection.classList.add('hidden');
    
    if (currentAnalysisType === 'url') {
        urlInput.value = '';
        urlInput.focus();
    }
    
    riskScore.textContent = '0';
    riskScore.style.color = '#00d4ff';
    scoreRingProgress.style.strokeDashoffset = 534;
});

// ===================================
// Download Report
// ===================================
downloadReportBtn.addEventListener('click', () => {
    if (!currentResults) return;
    
    const report = {
        analysis_type: currentAnalysisType,
        timestamp: new Date().toISOString(),
        results: currentResults
    };
    
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `phishguard-report-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
});

// ===================================
// Utility Functions
// ===================================
function setLoadingState(button, isLoading) {
    if (isLoading) {
        button.disabled = true;
        button.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Analyzing...';
    } else {
        button.disabled = false;
        const originalText = button.getAttribute('data-original-text') || 'Analyze';
        button.innerHTML = button.dataset.originalHtml || `<span class="btn-text">${originalText}</span><i class="fas fa-arrow-right btn-icon"></i>`;
    }
}

function formatFileSize(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(2) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
}

function showError(message) {
    const errorDiv = document.createElement('div');
    errorDiv.style.cssText = `
        position: fixed;
        top: 20px;
        left: 50%;
        transform: translateX(-50%);
        background: rgba(255, 59, 59, 0.95);
        color: white;
        padding: 18px 35px;
        border-radius: 12px;
        font-weight: 600;
        z-index: 10000;
        box-shadow: 0 5px 30px rgba(255, 59, 59, 0.5);
        animation: fadeInDown 0.3s ease;
        max-width: 90%;
        text-align: center;
        border: 2px solid #ff3b3b;
    `;
    errorDiv.textContent = message;
    
    document.body.appendChild(errorDiv);
    
    setTimeout(() => {
        errorDiv.style.animation = 'fadeOut 0.3s ease';
        setTimeout(() => {
            if (document.body.contains(errorDiv)) {
                document.body.removeChild(errorDiv);
            }
        }, 300);
    }, 4000);
}

// ===================================
// Initialize
// ===================================
console.log('🔐 PhishGuard Pro - Multi-Threat Analysis Platform');
console.log('Version: 2.0.0');
console.log('API Endpoint:', API_BASE_URL);
console.log('Modules: URL Detection | Malware Analysis | APK Scanner');

// Load initial stats
updateStats();

// Store original button HTML
document.querySelectorAll('.analyze-btn').forEach(btn => {
    btn.dataset.originalHtml = btn.innerHTML;
});

// Add CSS animations
const style = document.createElement('style');
style.textContent = `
    @keyframes fadeOut {
        from { opacity: 1; transform: translateX(-50%) translateY(0); }
        to { opacity: 0; transform: translateX(-50%) translateY(-20px); }
    }
`;
document.head.appendChild(style);