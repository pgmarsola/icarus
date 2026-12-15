package main

import (
	"fmt"

	"icarus/structure/audit"
	"icarus/structure/core"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/widget"
)

// buildAuditTab builds the "Auditoria" tab: the signed audit records the chain
// holds for every lab run, each re-verified when listed. It returns the tab's
// content and a refresh function (called when the tab is opened and by the
// Atualizar button).
//
// Records are only visible once their block is finalized, i.e. after
// core.ConfirmationDepth more blocks have been mined on top of it.
func buildAuditTab() (fyne.CanvasObject, func()) {
	status := widget.NewLabel("Inicie a blockchain para ver o histórico de auditoria.")
	status.Wrapping = fyne.TextWrapWord

	hint := widget.NewLabel(fmt.Sprintf(
		"Cada execução grava um registro assinado na chain. Ele aparece aqui depois de %d blocos de confirmação.",
		core.ConfirmationDepth))
	hint.Wrapping = fyne.TextWrapWord

	detail := widget.NewLabel("Selecione um registro para ver os detalhes.")
	detail.Wrapping = fyne.TextWrapWord
	detailScroll := container.NewVScroll(detail)

	// entries is only touched from the UI thread (render callbacks and
	// fyne.Do), never from the loading goroutine.
	var entries []audit.Entry

	list := widget.NewList(
		func() int { return len(entries) },
		func() fyne.CanvasObject {
			label := widget.NewLabel("template template template template")
			label.Truncation = fyne.TextTruncateEllipsis
			return label
		},
		func(id widget.ListItemID, item fyne.CanvasObject) {
			if id < len(entries) {
				item.(*widget.Label).SetText(entries[id].Summary())
			}
		},
	)
	list.OnSelected = func(id widget.ListItemID) {
		if id < len(entries) {
			detail.SetText(entries[id].Detail())
		}
	}

	var refreshBtn *widget.Button
	loading := false

	refresh := func() {
		if loading {
			return
		}
		if chain == nil {
			status.SetText("Inicie a blockchain para ver o histórico de auditoria.")
			return
		}

		loading = true
		refreshBtn.Disable()
		status.SetText("Lendo e verificando os registros...")

		go func() {
			var found []audit.Entry
			var loadErr any

			func() {
				// Reading the chain must never take the GUI down.
				defer func() { loadErr = recover() }()
				found = audit.Entries(chain)
			}()

			fyne.Do(func() {
				defer func() {
					loading = false
					refreshBtn.Enable()
				}()

				if loadErr != nil {
					status.SetText(fmt.Sprintf("Não foi possível ler a chain: %v", loadErr))
					return
				}

				entries = found
				list.UnselectAll()
				list.Refresh()
				detail.SetText("Selecione um registro para ver os detalhes.")
				status.SetText(audit.Summarize(found).String())
			})
		}()
	}

	refreshBtn = widget.NewButton("Atualizar", refresh)

	split := container.NewHSplit(list, detailScroll)
	split.Offset = 0.55

	top := container.NewVBox(
		container.NewHBox(refreshBtn),
		status,
		hint,
	)

	return container.NewBorder(top, nil, nil, nil, split), refresh
}
