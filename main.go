package main

import (
	"fmt"
	"image/color"
	"io/ioutil"
	"net"
	"net/url"

	"icarus/services/server"
	"icarus/structure/attacker"
	"icarus/structure/audit"
	"icarus/structure/core"
	"icarus/structure/lab"
	"icarus/structure/member"
	"icarus/structure/miner"
	"icarus/structure/scenario"
	"icarus/structure/validator"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/storage"
	"fyne.io/fyne/v2/widget"
)

const (
	appVersion       = "1.0.0"
	documentationURL = "https://github.com/pgmarsola/icarus"
)

var chain *core.Blockchain

func init() {
	// Stamp every audit record with the build that produced it.
	audit.ToolVersion = appVersion
}

func main() {
	a := app.NewWithID("icarus-blockchain-gui")
	w := a.NewWindow("Icarus Blockchain GUI")
	w.Resize(fyne.NewSize(720, 400))
	w.SetFixedSize(true)

	themeVariant := a.Settings().ThemeVariant()
	var logoPath string
	if themeVariant == fyne.CurrentApp().Settings().ThemeVariant() {
		logoPath = "assets/logo_light.png"
	} else {
		logoPath = "assets/logo_dark.png"
	}

	icon, err := fyne.LoadResourceFromPath(logoPath)
	if err != nil {
		panic("Erro ao carregar o ícone: " + err.Error())
	}
	w.SetIcon(icon)

	rpcURLChan := make(chan string)

	logo := canvas.NewImageFromFile(logoPath)
	logo.FillMode = canvas.ImageFillContain
	logo.SetMinSize(fyne.NewSize(200, 100))

	explorerLabel := widget.NewLabel("Blocos em tempo real:")
	explorerLink := widget.NewHyperlink("", nil)
	explorerURLBox := container.NewHBox(explorerLabel, explorerLink)

	profilesLabel := widget.NewLabel("Perfis de atacantes:")
	profilesLink := widget.NewHyperlink("", nil)
	profilesURLBox := container.NewHBox(profilesLabel, profilesLink)

	versionLabel := widget.NewLabel("Versão: " + appVersion)
	docBtn := widget.NewHyperlink("Acesse a documentação no github", parseURL(documentationURL))

	blockchainRunning := false
	var exechain *widget.Button

	btnText := "Iniciar Blockchain"
	if core.DBExists() {
		btnText = "Continuar Blockchain"
	}

	bgexechain := canvas.NewRectangle(color.RGBA{R: 0, G: 190, B: 0, A: 255})

	exechain = widget.NewButton(btnText, func() {
		if blockchainRunning {
			return
		}
		blockchainRunning = true
		if blockchainRunning {
			exechain.SetText("Blockchain em execução")
			exechain.Disable()
			bgexechain.FillColor = color.RGBA{R: 255, G: 168, B: 0, A: 255}
		}

		go func() {
			// A panic anywhere in this startup sequence (or in the miner
			// it launches) must never take the whole GUI process down —
			// log it to the terminal and leave the window usable instead.
			defer func() {
				if r := recover(); r != nil {
					fmt.Println("Erro ao iniciar a blockchain (recuperado):", r)
				}
			}()

			if core.DBExists() {
				address, err := member.GetFirstMemberAddress()
				if err != nil {
					fmt.Println("Erro ao obter address do membro:", err)
					return
				}
				chain = core.ContinueBlockchain(address)
			} else {
				chain = core.InitBlockchain()
			}
			// Note: the chain's database is intentionally NOT closed here.
			// This goroutine returns almost immediately after launching the
			// miner and RPC server below (both non-blocking `go` calls), so
			// a `defer chain.Database.Close()` at this scope used to close
			// the database seconds after startup — after which every later
			// use of the global `chain` (mining, the attack lab, RPC calls)
			// operated on a closed database. The database is closed exactly
			// once, when the window itself closes (see SetCloseIntercept).
			//
			// miner.Mine reuses this same open chain for every mining tick
			// instead of reopening the database itself — reopening BadgerDB
			// on a directory that's already open is what used to panic the
			// whole app roughly every 30 seconds (see structure/miner/miner.go).
			go miner.Mine(chain)

			listener, err := net.Listen("tcp", "127.0.0.1:1122")
			if err != nil {
				fmt.Println("Erro ao iniciar o listener RPC:", err)
				return
			}
			rpcURL := fmt.Sprintf("http://%s", listener.Addr().String())
			rpcURLChan <- rpcURL
			go server.StartRPCServer(listener, chain)
		}()
	})

	containerexechain := container.NewHBox(bgexechain, exechain)

	centerexechain := container.New(layout.NewCenterLayout(), containerexechain)

	mdContent := ""
	if data, err := ioutil.ReadFile("assets/.md/doc.md"); err == nil {
		mdContent = string(data)
	}
	preview := widget.NewRichTextFromMarkdown(mdContent)

	// Container para borda. O preview do markdown vai num scroll horizontal
	// próprio para que linhas longas (ex.: blocos de código do doc.md)
	// nunca forcem a janela (fixa em 720px de largura) a estourar.
	previewScroll := container.NewHScroll(container.NewPadded(preview))
	previewScroll.SetMinSize(fyne.NewSize(0, 160))
	previewBorder := container.NewVBox(
		canvas.NewLine(color.Gray{Y: 180}),
		previewScroll,
		canvas.NewLine(color.Gray{Y: 180}),
	)

	attackLabSection := buildAttackLabSection(a, w)

	content := container.NewVBox(
		logo,
		centerexechain,
		explorerURLBox,
		profilesURLBox,
		attackLabSection,
		previewBorder,
		versionLabel,
		docBtn,
	)

	scroll := container.NewVScroll(content)

	// Two tabs: the lab (everything above) and the audit trail of its runs.
	auditContent, refreshAudit := buildAuditTab()
	labTab := container.NewTabItem("Laboratório", scroll)
	auditTab := container.NewTabItem("Auditoria", auditContent)
	tabs := container.NewAppTabs(labTab, auditTab)
	tabs.OnSelected = func(selected *container.TabItem) {
		if selected == auditTab {
			refreshAudit()
		}
	}

	w.SetContent(tabs)

	go func() {
		for url := range rpcURLChan {
			fyne.Do(func() {
				a.SendNotification(&fyne.Notification{Title: "Icarus", Content: url + "/explorer"})
				explorerLink.SetText(url + "/explorer")
				explorerLink.SetURL(parseURL(url + "/explorer"))
				profilesLink.SetText(url + "/profiles")
				profilesLink.SetURL(parseURL(url + "/profiles"))
			})
		}
	}()

	w.SetCloseIntercept(func() {
		if chain != nil && chain.Database != nil {
			chain.Database.Close()
		}
		w.Close()
	})

	w.ShowAndRun()
}

func parseURL(link string) *url.URL {
	u, _ := url.Parse(link)
	return u
}

// buildAttackLabSection wires up the "attack lab" panel: pick a MITRE
// ATT&CK-mapped attacker persona, create it (with its own wallet),
// generate a disposable local sandbox for it to run against, and run its
// technique set against that sandbox with live step-by-step feedback,
// finishing by recording an encrypted report on the chain.
func buildAttackLabSection(a fyne.App, w fyne.Window) fyne.CanvasObject {
	title := widget.NewLabelWithStyle("Laboratório de Ataques (MITRE ATT&CK)", fyne.TextAlignLeading, fyne.TextStyle{Bold: true})
	warning := widget.NewLabel("Executa apenas contra um sandbox sintético gerado localmente ou contra alvos que VOCÊ cadastrou explicitamente em " + lab.ConfigPath() + " — nunca contra um caminho/URL digitado livremente na hora.")
	warning.Wrapping = fyne.TextWrapWord

	profiles := attacker.Catalog()
	profileNames := make([]string, len(profiles))
	for i, p := range profiles {
		profileNames[i] = p.Name
	}

	summary := widget.NewLabel("Selecione um perfil para ver o resumo.")
	summary.Wrapping = fyne.TextWrapWord

	selectedProfileID := ""

	profileSelect := widget.NewSelect(profileNames, nil)
	profileSelect.OnChanged = func(name string) {
		for _, p := range profiles {
			if p.Name == name {
				selectedProfileID = p.ID
				summary.SetText(fmt.Sprintf("Táticas: %s\n\n%s", joinTactics(p.Tactics), p.Summary))
				return
			}
		}
	}

	attackersList := widget.NewLabel("Nenhum atacante criado ainda.")
	attackersList.Wrapping = fyne.TextWrapWord

	var currentAttacker *attacker.Attacker
	var sandbox *lab.Sandbox
	var mockServer *lab.MockLoginServer
	var currentTarget *scenario.Target
	currentTargetDescription := ""

	envStatus := widget.NewLabel("Ambiente de laboratório: não gerado.")
	envStatus.Wrapping = fyne.TextWrapWord

	logEntry := widget.NewMultiLineEntry()
	logEntry.SetPlaceHolder("O feedback de cada etapa do cenário aparecerá aqui...")
	logEntry.Wrapping = fyne.TextWrapWord
	logScroll := container.NewVScroll(logEntry)
	logScroll.SetMinSize(fyne.NewSize(0, 220))

	appendLog := func(line string) {
		fyne.Do(func() {
			if logEntry.Text == "" {
				logEntry.SetText(line)
			} else {
				logEntry.SetText(logEntry.Text + "\n" + line)
			}
		})
	}

	// safe runs fn recovering from any panic instead of letting it escape:
	// an unrecovered panic in a button handler (or a goroutine it spawns)
	// takes the entire GUI process down, not just that one action. Every
	// attack-lab action (creating a persona, generating an environment,
	// running a scenario) goes through this so repeated use can't crash
	// the app, whatever the underlying cause.
	safe := func(label string, fn func()) {
		defer func() {
			if r := recover(); r != nil {
				appendLog(fmt.Sprintf("Erro inesperado em '%s' (recuperado, app continua rodando): %v", label, r))
			}
		}()
		fn()
	}

	const syntheticOption = "Sandbox sintético (automático)"
	configuredTargets := map[string]lab.ConfiguredTarget{}

	targetSelect := widget.NewSelect([]string{syntheticOption}, nil)
	targetSelect.SetSelected(syntheticOption)

	targetsHint := widget.NewLabel("")
	targetsHint.Wrapping = fyne.TextWrapWord
	refreshTargetsHint := func() {
		fyne.Do(func() {
			targetsHint.SetText(fmt.Sprintf("Arquivo de alvos em uso: %s (veja o README gerado ao lado). Se nenhum arquivo válido for selecionado, o laboratório usa o sandbox sintético abaixo.", lab.ConfigPath()))
		})
	}
	refreshTargetsHint()

	reloadTargets := func() {
		targets, err := lab.LoadConfiguredTargets()
		if err != nil {
			appendLog("Erro ao carregar " + lab.ConfigPath() + ": " + err.Error())
			return
		}

		options := []string{syntheticOption}
		configuredTargets = map[string]lab.ConfiguredTarget{}
		for _, t := range targets {
			label := fmt.Sprintf("%s [%s]", t.Name, t.Kind)
			options = append(options, label)
			configuredTargets[label] = t
		}

		fyne.Do(func() {
			targetSelect.SetOptions(options)
		})
	}

	reloadTargetsBtn := widget.NewButton("Recarregar Alvos", func() {
		reloadTargets()
		appendLog("Lista de alvos configurados recarregada de " + lab.ConfigPath())
	})

	selectTargetsFileBtn := widget.NewButton("Selecionar arquivo...", func() {
		fd := dialog.NewFileOpen(func(reader fyne.URIReadCloser, err error) {
			if err != nil {
				appendLog("Erro ao selecionar arquivo de alvos: " + err.Error())
				return
			}
			if reader == nil {
				// Usuário cancelou a seleção; mantém o arquivo em uso.
				return
			}
			path := reader.URI().Path()
			reader.Close()

			lab.SetConfigPath(path)
			refreshTargetsHint()
			reloadTargets()
			appendLog("Arquivo de alvos selecionado: " + path)
		}, w)
		fd.SetFilter(storage.NewExtensionFileFilter([]string{".json"}))
		fd.Show()
	})

	useDefaultTargetsFileBtn := widget.NewButton("Usar padrão", func() {
		lab.SetConfigPath("")
		refreshTargetsHint()
		reloadTargets()
		appendLog("Voltou a usar o arquivo de alvos padrão: " + lab.ConfigPath())
	})

	go reloadTargets()

	createAttackerBtn := widget.NewButton("Criar Atacante", func() {
		safe("Criar Atacante", func() {
			if selectedProfileID == "" {
				appendLog("Selecione um perfil antes de criar um atacante.")
				return
			}

			attackers, _ := attacker.CreateAttackers()
			newAttacker, err := attackers.NewAttacker(selectedProfileID)
			if err != nil {
				appendLog("Erro ao criar atacante: " + err.Error())
				return
			}
			attackers.SaveFiles()
			currentAttacker = newAttacker

			fyne.Do(func() {
				attackersList.SetText(fmt.Sprintf("Atacante ativo: %s\nEndereço (wallet): %s", newAttacker.Name, newAttacker.Address))
			})
			appendLog(fmt.Sprintf("Atacante '%s' criado com wallet %s", newAttacker.Name, newAttacker.Address))
		})
	})

	generateEnvBtn := widget.NewButton("Gerar Ambiente", func() {
		selection := targetSelect.Selected

		go safe("Gerar Ambiente", func() {
			if selection == "" || selection == syntheticOption {
				// Stop any previous synthetic mock server before starting a
				// new one, to avoid leaking loopback listeners across runs.
				if mockServer != nil {
					mockServer.Stop()
					mockServer = nil
				}

				newSandbox, err := lab.NewSandbox()
				if err != nil {
					appendLog("Erro ao gerar sandbox: " + err.Error())
					return
				}
				newMockServer, err := lab.StartMockLoginServer()
				if err != nil {
					appendLog("Erro ao iniciar servidor de login simulado: " + err.Error())
					return
				}

				sandbox = newSandbox
				mockServer = newMockServer
				target := scenario.Target{
					SandboxDir: sandbox.Root,
					LoginURL:   mockServer.URL + "/login",
					FilesURL:   mockServer.URL + "/files",
				}
				currentTarget = &target
				currentTargetDescription = "sandbox sintético: " + sandbox.Root

				fyne.Do(func() {
					envStatus.SetText(fmt.Sprintf("Sandbox: %s\nLogin simulado: %s/login", sandbox.Root, mockServer.URL))
				})
				appendLog("Ambiente de laboratório sintético gerado: " + sandbox.Root)
				appendLog("Servidor de login simulado (loopback) em: " + mockServer.URL)
				return
			}

			ct, ok := configuredTargets[selection]
			if !ok {
				appendLog("Alvo configurado não encontrado; clique em 'Recarregar Alvos Configurados'.")
				return
			}

			target, err := ct.ToScenarioTarget()
			if err != nil {
				appendLog("Alvo configurado inválido: " + err.Error())
				return
			}

			currentTarget = &target
			currentTargetDescription = fmt.Sprintf("%s [%s]: %s", ct.Name, ct.Kind, ct.Path)
			if target.AuthorizationNote != "" {
				currentTargetDescription += " (autorização: " + target.AuthorizationNote + ")"
			}

			fyne.Do(func() {
				envStatus.SetText("Alvo configurado selecionado: " + currentTargetDescription)
			})
			appendLog("Alvo configurado pronto para uso: " + currentTargetDescription)
		})
	})

	var runBtn *widget.Button
	runBtn = widget.NewButton("Executar Cenário", func() {
		if currentAttacker == nil {
			appendLog("Crie um atacante antes de executar o cenário.")
			return
		}
		if currentTarget == nil {
			appendLog("Gere/selecione um ambiente antes de executar o cenário.")
			return
		}
		if chain == nil {
			appendLog("Inicie ou continue a blockchain antes de executar o cenário.")
			return
		}

		validators, err := validator.CreateValidators()
		if err != nil || len(validators.GetAllAdresses()) == 0 {
			appendLog("Nenhum validador disponível para assinar o bloco do relatório.")
			return
		}
		minerAddress := validators.GetAllAdresses()[0]
		minerWallet := validators.GetValidator(minerAddress)

		target := *currentTarget
		targetDescription := currentTargetDescription

		fyne.Do(func() { runBtn.Disable() })
		appendLog(fmt.Sprintf("--- Iniciando cenário para '%s' contra %s ---", currentAttacker.Name, targetDescription))

		go func() {
			defer fyne.Do(func() { runBtn.Enable() })

			safe("Executar Cenário", func() {
				_, reportPath, err := currentAttacker.RunExercise(chain, minerWallet, target, targetDescription, func(step scenario.StepResult) {
					status := "FALHOU"
					if step.Success {
						status = "SUCESSO"
					}
					appendLog(fmt.Sprintf("[%s] %s (%s): %s", status, step.TechniqueName, step.TechniqueID, step.Detail))
				})

				if err != nil {
					appendLog("Erro: " + err.Error())
					return
				}
				appendLog("Documento gerado em: " + reportPath)
				appendLog("--- Cenário concluído. Relatório cifrado e registro de auditoria assinado gravados na chain. ---")
			})
		}()
	})

	// Linhas de botões/seletores ficam num scroll horizontal próprio: se a
	// soma dos elementos for mais larga que a janela (fixa em 720px), ela
	// ganha uma barra de rolagem em vez de estourar o layout.
	hrow := func(objects ...fyne.CanvasObject) fyne.CanvasObject {
		return container.NewHScroll(container.NewHBox(objects...))
	}

	return container.NewVBox(
		canvas.NewLine(color.Gray{Y: 180}),
		title,
		warning,
		profileSelect,
		summary,
		hrow(createAttackerBtn),
		attackersList,
		targetsHint,
		hrow(selectTargetsFileBtn, useDefaultTargetsFileBtn),
		hrow(targetSelect, reloadTargetsBtn),
		hrow(generateEnvBtn, runBtn),
		envStatus,
		logScroll,
		canvas.NewLine(color.Gray{Y: 180}),
	)
}

func joinTactics(tactics []string) string {
	out := ""
	for i, t := range tactics {
		if i > 0 {
			out += ", "
		}
		out += t
	}
	return out
}
