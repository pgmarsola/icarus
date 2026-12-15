// Package lab creates the only kind of "target" the attack lab is allowed
// to run against: a disposable, local, synthetic environment. It never
// touches anything outside its own generated sandbox directory and never
// listens on anything but the loopback interface, so attack techniques run
// against fixtures created for the exercise, not real infrastructure.
package lab

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"icarus/structure/utils"
)

// Sandbox is one disposable lab environment: a directory tree seeded with
// synthetic "sensitive" files for discovery/credential-hunting techniques
// to find.
type Sandbox struct {
	Root string
}

var fixtureFiles = map[string]string{
	"config/app.config":       "db_host=127.0.0.1\ndb_user=app\ndb_password=Sup3rSecret!\n",
	"backup/credentials.bak":  "admin:Lab#2024\nservice-account:Tr0ub4dor&3\n",
	"notes/todo.txt":          "lembrar de trocar as senhas padrão do ambiente de laboratório\n",
	"reports/quarterly.txt":   "nada sensível aqui, apenas números fictícios de exemplo\n",
	"scripts/deploy.sh":       "#!/bin/sh\n# script de exemplo, sem segredos\necho deploying\n",
	"hr/employees_sample.csv": "name,role\nana,analyst\nbruno,engineer\n",
	// system/scheduled-task.txt models a classic local privilege-escalation
	// misconfiguration: a task that runs with elevated privileges but
	// executes a script from a location any local user can modify. The
	// Privilege Escalation Actor persona's T1068 technique looks for this
	// exact combination (runs_as elevated + writable_by any) and, when
	// found, simulates rewriting that script to run as the elevated user.
	"system/scheduled-task.txt": "task: nightly-backup-agent\nruns_as: root\nscript_path: /opt/agent/backup.sh\nwritable_by: any-user\n",
}

// NewSandbox generates a fresh sandbox directory under utils.GetLabPath(),
// populated with fixture files, and returns it.
func NewSandbox() (*Sandbox, error) {
	root := filepath.Join(utils.GetLabPath(), fmt.Sprintf("sandbox-%d", time.Now().UnixNano()))

	if err := os.MkdirAll(root, 0755); err != nil {
		return nil, err
	}

	for relPath, content := range fixtureFiles {
		fullPath := filepath.Join(root, filepath.FromSlash(relPath))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
			return nil, err
		}
		if err := os.WriteFile(fullPath, []byte(content), 0644); err != nil {
			return nil, err
		}
	}

	return &Sandbox{Root: root}, nil
}

// IsWithinLab reports whether path is confined to the lab root, which is
// the only place the scenario engine is allowed to read from. This keeps
// "point it at a folder" scoped to folders the lab itself generated.
func IsWithinLab(path string) (bool, error) {
	labRoot, err := filepath.Abs(utils.GetLabPath())
	if err != nil {
		return false, err
	}
	target, err := filepath.Abs(path)
	if err != nil {
		return false, err
	}

	rel, err := filepath.Rel(labRoot, target)
	if err != nil {
		return false, nil
	}

	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)), nil
}

// Cleanup removes the sandbox directory entirely.
func (s *Sandbox) Cleanup() error {
	return os.RemoveAll(s.Root)
}
