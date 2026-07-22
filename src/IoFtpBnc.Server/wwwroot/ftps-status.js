async function refreshFtpsStatus() {
  try {
    const config = await fetch('/api/config').then(response => response.json());
    document.getElementById('ftps').textContent = config.explicitFtpsConfigured ? 'FTPS ready' : 'FTPS off';
  } catch {
    document.getElementById('ftps').textContent = 'FTPS unknown';
  }
}

setInterval(refreshFtpsStatus, 5000);
refreshFtpsStatus();
