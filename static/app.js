const traceTitle = document.querySelector("#trace-title");
const trace = document.querySelector("#trace");
const summary = document.querySelector("#summary");

function showResult(payload) {
  traceTitle.textContent = payload.title;
  trace.replaceChildren();
  payload.result.trace.forEach((line) => {
    const item = document.createElement("li");
    item.textContent = line;
    trace.append(item);
  });
  const result = payload.result;
  const output = result.shared_secret !== undefined
    ? `Shared secret: ${result.shared_secret}`
    : `Ciphertext: (${result.ciphertext.c1}, ${result.ciphertext.c2}) · Plaintext kembali: ${result.recovered_message}`;
  summary.classList.remove("empty");
  summary.textContent = output;
}

document.querySelectorAll(".operation-form").forEach((form) => {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector("button[type=submit]");
    button.disabled = true;
    button.textContent = "Memproses…";
    try {
      const body = new FormData(form);
      body.append("operation", form.dataset.operation);
      const response = await fetch("/api/run", { method: "POST", body });
      const payload = await response.json();
      if (!response.ok || !payload.ok) throw new Error(payload.error || "Proses gagal.");
      showResult(payload);
    } catch (error) {
      traceTitle.textContent = "Input belum valid";
      trace.replaceChildren();
      summary.classList.remove("empty");
      summary.textContent = error.message;
    } finally {
      button.disabled = false;
      button.innerHTML = "Jalankan kembali <span>→</span>";
    }
  });
});

document.querySelector("#clear-trace").addEventListener("click", () => {
  traceTitle.textContent = "Belum ada proses";
  trace.replaceChildren();
  summary.className = "summary empty";
  summary.textContent = "Jalankan salah satu eksperimen untuk melihat hasilnya.";
});
