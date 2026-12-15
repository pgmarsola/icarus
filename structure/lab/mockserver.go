package lab

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"icarus/structure/utils"
)

// MockLoginServer is a deliberately weak, loopback-only fixture app for the
// attack lab's web-facing techniques to practice against. It is not a real
// application and must never be exposed beyond 127.0.0.1.
//
// Besides the weak /login form (Credential Access persona), it also serves
// a small "public files" area at /files that reproduces a classic
// real-world bug: building the on-disk path with filepath.Join(base,
// userInput) and trusting that alone to keep reads inside base. Join only
// cleans the resulting path — it does not reject a "../" that walks the
// result outside base — so a name like "../vault/secret.txt" escapes the
// intended public directory into filesRoot/vault, which the Web
// Application Attacker persona's Exploit Public-Facing Application
// technique (T1190) demonstrates.
type MockLoginServer struct {
	URL      string
	Username string
	Password string

	// PublicDir is the directory /files is (insecurely) confined to.
	// VaultFile sits outside it, as a sibling, and holds the fixture
	// "secret" a path-traversal exploit can reach.
	PublicDir string
	VaultFile string

	filesRoot string
	listener  net.Listener
	server    *http.Server
}

// StartMockLoginServer starts the loopback-only fixture app and returns
// once it is ready to accept connections.
func StartMockLoginServer() (*MockLoginServer, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}

	filesRoot := filepath.Join(utils.GetLabPath(), fmt.Sprintf("webapp-%d", time.Now().UnixNano()))
	publicDir := filepath.Join(filesRoot, "public")
	vaultDir := filepath.Join(filesRoot, "vault")
	if err := os.MkdirAll(publicDir, 0755); err != nil {
		listener.Close()
		return nil, err
	}
	if err := os.MkdirAll(vaultDir, 0755); err != nil {
		listener.Close()
		return nil, err
	}

	publicFile := filepath.Join(publicDir, "public.txt")
	if err := os.WriteFile(publicFile, []byte("bem-vindo à área pública de arquivos\n"), 0644); err != nil {
		listener.Close()
		return nil, err
	}
	vaultFile := filepath.Join(vaultDir, "secret.txt")
	vaultContent := "internal_api_token=Vault#Tok3n-9f3a\nFLAG{path-traversal-exposes-internal-vault}\n"
	if err := os.WriteFile(vaultFile, []byte(vaultContent), 0644); err != nil {
		listener.Close()
		return nil, err
	}

	m := &MockLoginServer{
		URL:       "http://" + listener.Addr().String(),
		Username:  "admin",
		Password:  "Lab#2024",
		PublicDir: publicDir,
		VaultFile: vaultFile,
		filesRoot: filesRoot,
		listener:  listener,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/login", m.handleLogin)
	mux.HandleFunc("/files", m.handleFiles)

	m.server = &http.Server{Handler: mux}
	go m.server.Serve(listener)

	return m, nil
}

func (m *MockLoginServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	user := r.FormValue("user")
	pass := r.FormValue("pass")

	if user == m.Username && pass == m.Password {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
		return
	}

	w.WriteHeader(http.StatusUnauthorized)
	w.Write([]byte("unauthorized"))
}

// handleFiles serves files "confined" to m.PublicDir the naive, vulnerable
// way real apps sometimes do: filepath.Join(base, name) without checking
// that the joined result actually stays under base. Join happily resolves
// a leading "../" in name, so this is intentionally exploitable by design
// (see the doc comment on MockLoginServer) — it must never be copied into
// a real handler.
func (m *MockLoginServer) handleFiles(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		name = "public.txt"
	}

	path := filepath.Join(m.PublicDir, name)

	// #nosec G703 -- INTENTIONAL: this loopback-only fixture reproduces a
	// real path-traversal bug on purpose so the T1190 simulation has
	// something to find. It must never be copied into a real handler.
	data, err := os.ReadFile(path)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "text/plain")
	w.WriteHeader(http.StatusOK)
	w.Write(data)
}

// Stop shuts the fixture server down and removes the on-disk files it
// created for /files.
func (m *MockLoginServer) Stop() error {
	err := m.server.Shutdown(context.Background())
	if m.filesRoot != "" {
		os.RemoveAll(m.filesRoot)
	}
	return err
}
