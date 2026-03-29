chrome.runtime.sendMessage({ type: "FETCH_STATS" }, (res) => {
  const dot = document.getElementById("dot");
  const bar = document.getElementById("status-bar");
  const btn = document.getElementById("dash-btn");

  if (res && res.ok) {
    dot.className    = "dot online";
    bar.className    = "online";
    bar.textContent  = "Backend online";
    document.getElementById("s-total").textContent    = res.data.total_blocked;
    document.getElementById("s-high").textContent     = res.data.high_risk_count;
    document.getElementById("s-sessions").textContent = res.data.session_count;
    btn.disabled = false;
  } else {
    dot.className   = "dot offline";
    bar.className   = "offline";
    bar.textContent = "Backend offline — run uvicorn";
    btn.disabled    = true;
  }
});

document.getElementById("dash-btn").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "OPEN_DASHBOARD" });
});
