const scanButton = document.getElementById('scan-button');
const urlInput = document.getElementById('url-input');
const statusMessage = document.getElementById('status-message');
const predictionValue = document.getElementById('prediction-value');
const riskBar = document.getElementById('risk-bar');
const riskValue = document.getElementById('risk-value');
const featuresList = document.getElementById('features-list');
const confidenceValue = document.getElementById('confidence-value');

const defaultFeatures = [
  'HTTPS',
  'URL Length',
  'Domain Length',
  'Dots',
  'Digits',
  'Special Characters',
  'Suspicious Keyword',
];

function setLoading(isLoading) {
  scanButton.disabled = isLoading;
  scanButton.textContent = isLoading ? 'Scanning...' : 'Scan';
  statusMessage.textContent = isLoading ? 'Analyzing URL, please wait...' : '';
}

function updateMetrics(data) {
  predictionValue.textContent = data.status;
  riskValue.textContent = `${data.risk_score}%`;
  riskBar.style.width = `${data.risk_score}%`;
  confidenceValue.textContent = `${data.confidence}%`;

  const featureItems = [
    { label: 'HTTPS', value: data.features.https ? 'Yes' : 'No' },
    { label: 'URL Length', value: data.features.length },
    { label: 'Domain Length', value: data.features.domain_length },
    { label: 'Dots', value: data.features.dots },
    { label: 'Digits', value: data.features.digits },
    { label: 'Special Characters', value: data.features.special_chars },
    { label: 'Suspicious Keyword', value: data.features.suspicious_keyword ? 'Yes' : 'No' },
  ];

  featuresList.innerHTML = '';
  featureItems.forEach((feature) => {
    const item = document.createElement('li');
    item.innerHTML = `<span>${feature.label}</span><span>${feature.value}</span>`;
    featuresList.appendChild(item);
  });
}

async function scanUrl() {
  const url = urlInput.value.trim();
  if (!url) {
    statusMessage.textContent = 'Please enter a valid URL to scan.';
    return;
  }

  setLoading(true);
  try {
    const response = await fetch('/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    });

    const data = await response.json();
    if (!response.ok) {
      statusMessage.textContent = data.error || 'Unable to analyze the URL.';
      return;
    }
    updateMetrics(data);
  } catch (error) {
    statusMessage.textContent = 'Network error while scanning. Try again later.';
  } finally {
    setLoading(false);
  }
}

scanButton.addEventListener('click', scanUrl);
urlInput.addEventListener('keypress', (event) => {
  if (event.key === 'Enter') {
    scanUrl();
  }
});
