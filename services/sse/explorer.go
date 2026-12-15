// Package sse serves the block explorer: a small HTML page (GET /explorer)
// that opens a live event stream (GET /explorer/stream) and renders every
// newly mined block the instant it lands on the chain, on top of the most
// recent blocks already on it.
package sse

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"icarus/structure/core"
)

const recentBlocksBacklog = 25

// blockPayload is the JSON shape sent to the browser for both the initial
// backlog and each live update.
type blockPayload struct {
	Hash      string `json:"hash"`
	PrevHash  string `json:"prevHash"`
	Height    int    `json:"height"`
	Timestamp string `json:"timestamp"`
	TxCount   int    `json:"txCount"`
	Validator string `json:"validator"`
}

func toPayload(hash, prevHash []byte, height int, timestampUnixNano int64, txCount int, validator []byte) blockPayload {
	return blockPayload{
		Hash:      hex.EncodeToString(hash),
		PrevHash:  hex.EncodeToString(prevHash),
		Height:    height,
		Timestamp: time.Unix(0, timestampUnixNano).Format(time.RFC3339),
		TxCount:   txCount,
		Validator: hex.EncodeToString(validator),
	}
}

// HandleExplorerPage serves the live-updating HTML view of the chain.
func HandleExplorerPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(explorerHTML))
}

// MakeExplorerStreamHandler builds the SSE handler for chain: on connect it
// flushes the most recent blocks already mined, then streams every
// subsequently mined block as it happens (no polling/re-sending of stale
// data, unlike the old fixed 1s-poll implementation).
func MakeExplorerStreamHandler(chain *core.Blockchain) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, `{"error":"streaming não suportado"}`, http.StatusInternalServerError)
			return
		}

		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Expose-Headers", "Content-Type")
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")

		send := func(p blockPayload) {
			data, err := json.Marshal(p)
			if err != nil {
				return
			}
			fmt.Fprintf(w, "data: %s\n\n", data)
			flusher.Flush()
		}

		// Backlog first, oldest first, so the page can just append.
		recent := chain.RecentBlocks(recentBlocksBacklog)
		for i := len(recent) - 1; i >= 0; i-- {
			b := recent[i]
			send(toPayload(b.Hash, b.PrevHash, b.Height, b.Timestamp, len(b.Transactions), b.Validator))
		}

		events, cancel := chain.Subscribe()
		defer cancel()

		ctx := r.Context()
		for {
			select {
			case <-ctx.Done():
				return
			case ev, ok := <-events:
				if !ok {
					return
				}
				send(toPayload(ev.Hash, ev.PrevHash, ev.Height, ev.Timestamp, ev.TxCount, ev.Validator))
			}
		}
	}
}

const explorerHTML = `<!DOCTYPE html>
<html lang="pt-br">
<head>
<meta charset="utf-8">
<title>Icarus — Blocos em tempo real</title>
<style>
  body { font-family: -apple-system, Segoe UI, Arial, sans-serif; background: #0b0d12; color: #e6e6e6; margin: 0; padding: 24px; }
  h1 { font-size: 18px; font-weight: 600; margin-bottom: 4px; }
  #status { color: #8a8f98; font-size: 13px; margin-bottom: 16px; }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #1e2127; }
  th { color: #8a8f98; font-weight: 500; }
  td.mono { font-family: ui-monospace, Consolas, monospace; }
  tr.new { animation: flash 1.2s ease-out; }
  @keyframes flash { from { background: #1c3a2e; } to { background: transparent; } }
</style>
</head>
<body>
  <h1>Icarus — Blocos em tempo real</h1>
  <div id="status">Conectando ao stream...</div>
  <table>
    <thead><tr><th>Altura</th><th>Hash</th><th>Prev Hash</th><th>Tx</th><th>Validador</th><th>Horário</th></tr></thead>
    <tbody id="blocks"></tbody>
  </table>
  <script>
    const tbody = document.getElementById('blocks');
    const status = document.getElementById('status');
    const seen = new Set();
    const short = (h) => h && h.length > 10 ? h.slice(0, 10) + '…' : h;

    function prepend(b) {
      if (seen.has(b.hash)) return;
      seen.add(b.hash);
      const tr = document.createElement('tr');
      tr.className = 'new';
      tr.innerHTML =
        '<td>' + b.height + '</td>' +
        '<td class="mono" title="' + b.hash + '">' + short(b.hash) + '</td>' +
        '<td class="mono" title="' + b.prevHash + '">' + short(b.prevHash) + '</td>' +
        '<td>' + b.txCount + '</td>' +
        '<td class="mono" title="' + b.validator + '">' + short(b.validator) + '</td>' +
        '<td>' + b.timestamp + '</td>';
      tbody.insertBefore(tr, tbody.firstChild);
    }

    const source = new EventSource('/explorer/stream');
    source.onopen = () => { status.textContent = 'Conectado — atualizando a cada novo bloco minerado.'; };
    source.onerror = () => { status.textContent = 'Conexão perdida, tentando reconectar...'; };
    source.onmessage = (e) => { prepend(JSON.parse(e.data)); };
  </script>
</body>
</html>`
