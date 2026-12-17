#requires -Version 5.1
<#
    Teste de UI (WPF) sem escanear nem alterar o sistema.
    Injeta itens FALSOS em memória, exercita filtros, seleção, ordenação, diálogos de confirmação e resumo.
    Executar com: powershell.exe -STA -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-GimmeUi.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$scriptPath = Join-Path (Split-Path -Parent $here) 'gimme.ps1'
. $scriptPath -NoLaunch

$global:UiTestResults = New-Object System.Collections.Generic.List[object]
function Add-UiTest {
    param([string]$Name, [bool]$Passed, [string]$Detail = '')
    $global:UiTestResults.Add([pscustomobject]@{ Name = $Name; Passed = $Passed; Detail = $Detail }) | Out-Null
}

$script:UiTestHook = {
    try {
        $low = New-ScanItem -Category 'Temporary files & thumbnails' -Name 'Item falso baixo risco' -Path 'C:\Fake\temp' -Targets @('C:\Fake\temp') -AllowedRoot 'C:\Fake\temp' -Bytes 1MB -CanDelete 'Yes' -Risk 'Low' -What 'Falso' -Consequence 'Nada' -Recoverable 'No' -Action 'DeleteFolderContents' -PreselectRequested $true
        $med = New-ScanItem -Category 'Large files' -Name 'Item falso médio' -Path 'C:\Fake\big.bin' -Targets @('C:\Fake\big.bin') -AllowedRoot 'C:\Fake' -Bytes 3MB -CanDelete 'With care' -Risk 'Medium' -What 'Falso' -Consequence 'Nada' -Recoverable 'Yes - quarantine' -Action 'QuarantinePaths' -PreselectRequested $true
        $blocked = New-ScanItem -Category 'WinSxS (DISM)' -Name 'Item falso bloqueado' -Path 'C:\Fake\winsxs' -Bytes 2MB -CanDelete 'No' -Risk 'High' -What 'Falso' -Consequence 'Nada' -Recoverable 'No' -Action 'None'
        $irrev = New-ScanItem -Category 'WinSxS (DISM)' -Name 'Item falso irreversível' -Path 'C:\Fake\winsxs' -Bytes 5MB -CanDelete 'With care' -Risk 'High' -What 'Falso' -Consequence 'Nada' -Recoverable 'No' -Action 'DismCleanup' -Irreversible $true
        $script:AllItems = @($low, $med, $blocked, $irrev)
        $script:HasScanned = $true; $script:CurrentCategoryKey = 'ALL'
        Update-CategoryList; Update-CategoryHeader; Update-DataGridView; Set-UiBusy $false

        Add-UiTest 'Categorias laterais: Todos + 3 categorias com itens' ($script:CategoryItems.Count -eq 4) ("itens={0}" -f $script:CategoryItems.Count)
        Add-UiTest 'Categorias laterais exibem o texto amigável (Display)' ($script:CategoriesList.DisplayMemberPath -eq 'Display' -and $script:CategoryItems[0].Display -match 'All items' -and $script:CategoryItems[0].Display -match 'item\(s\)') ([string]$script:CategoryItems[0].Display)
        Add-UiTest 'Logo vetorial embutida no cabeçalho' ($null -ne $script:Window.FindName('LogoMark'))
        Add-UiTest 'Somente item de risco Baixo/Sim vem pré-selecionado' ($low.Selected -and -not $med.Selected -and -not $blocked.Selected -and -not $irrev.Selected)
        Add-UiTest 'Item "Não" fica bloqueado (CanSelect=False)' ((-not $blocked.CanSelect) -and (-not $blocked.Selected))
        Add-UiTest 'Resumo de seleção e total corretos' ($script:SelectedSummary.Text -match '^1 item\(s\) selected' -and $script:SelectedTotalText.Text -match '1,00 MB') ($script:SelectedSummary.Text + ' | ' + $script:SelectedTotalText.Text)
        Add-UiTest 'Botão Limpar selecionados habilita com seleção e escaneamento' ($script:CleanButton.IsEnabled)

        $sizeCol = @($script:ItemsGrid.Columns | Where-Object { $_.Header -eq 'Size' })[0]
        $riskCol = @($script:ItemsGrid.Columns | Where-Object { $_.Header -eq 'Risk' })[0]
        Add-UiTest 'Ordenação por tamanho usa SizeBytes' ($sizeCol.SortMemberPath -eq 'SizeBytes') ([string]$sizeCol.SortMemberPath)
        Add-UiTest 'Ordenação por risco usa RiskOrder' ($riskCol.SortMemberPath -eq 'RiskOrder') ([string]$riskCol.SortMemberPath)

        $script:ItemsGrid.SelectedIndex = 0
        Add-UiTest 'Painel de detalhes mostra caminho, consequência e motivo' (($script:DetailPath.Text -eq 'C:\Fake\temp') -and $script:DetailWhat.Text -match 'What it is' -and $script:DetailConsequence.Text -match 'Consequence' -and $script:DetailReason.Text -match 'Reason') $script:DetailPath.Text

        # Filtro por categoria
        $idx = -1; for ($i = 0; $i -lt $script:CategoryItems.Count; $i++) { if ($script:CategoryItems[$i].Key -eq 'Large files') { $idx = $i } }
        $script:CategoriesList.SelectedIndex = $idx
        Add-UiTest 'Filtro por categoria atualiza a tabela' ($idx -ge 0 -and $script:ViewItems.Count -eq 1 -and $script:ViewItems[0].Category -eq 'Large files') ("idx={0}; view={1}" -f $idx, $script:ViewItems.Count)
        $script:CategoriesList.SelectedIndex = 0

        # Botões de seleção
        $script:ClearSelectionButton.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))
        Add-UiTest 'Limpar seleção deixa 0 selecionados e desabilita limpeza' ((@($script:AllItems | Where-Object { $_.Selected }).Count -eq 0) -and (-not $script:CleanButton.IsEnabled))
        $script:SelectRecommendedButton.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))
        Add-UiTest 'Selecionar recomendados remarca apenas o item de baixo risco' ((@($script:AllItems | Where-Object { $_.Selected }).Count -eq 1) -and $low.Selected)

        # Modo simulação altera o rótulo do botão
        $script:DryRunCheck.IsChecked = $true
        $script:DryRunCheck.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))
        Add-UiTest 'Modo simulação muda rótulo para Simulate cleanup' ([string]$script:CleanButton.Content -match 'Simulate') ([string]$script:CleanButton.Content)
        $script:DryRunCheck.IsChecked = $false
        $script:DryRunCheck.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))

        # Diálogo de confirmação (baixo risco): confirma e retorna True
        $t1 = New-Object Windows.Threading.DispatcherTimer
        $t1.Interval = [TimeSpan]::FromMilliseconds(250)
        $t1.Add_Tick({
            $t1.Stop()
            try {
                Add-UiTest 'Diálogo de confirmação abre com botão habilitado (sem irreversível)' ($null -ne $script:ConfirmDialogWindow -and $script:ConfirmButton.IsEnabled)
                $script:ConfirmButton.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))
            } catch { Add-UiTest 'Falha ao interagir com confirmação' $false $_.Exception.Message; try { $script:ConfirmDialogWindow.Close() } catch { } }
        })
        $t1.Start()
        $ok1 = Show-ConfirmDialog -SelectedItems @($low) -DryRun $false -CreateRestorePoint $false
        Add-UiTest 'Confirmação de item baixo risco retorna True' ([bool]$ok1)

        # Diálogo de confirmação (irreversível): botão começa desabilitado; exige ciência
        $doneIrrev = $false
        $t2 = New-Object Windows.Threading.DispatcherTimer
        $t2.Interval = [TimeSpan]::FromMilliseconds(250)
        $t2.Add_Tick({
            $t2.Stop()
            try {
                $before = ($null -ne $script:ConfirmButton -and -not $script:ConfirmButton.IsEnabled)
                Add-UiTest 'Confirmação irreversível começa com botão desabilitado' $before
                if ($script:ConfirmIrrevCheck) { $script:ConfirmIrrevCheck.IsChecked = $true }
                Add-UiTest 'Marcar ciência de irreversibilidade habilita confirmação' ($script:ConfirmButton.IsEnabled)
                $script:ConfirmButton.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))
            } catch { Add-UiTest 'Falha ao interagir com confirmação irreversível' $false $_.Exception.Message; try { $script:ConfirmDialogWindow.Close() } catch { } }
        })
        $t2.Start()
        $ok2 = Show-ConfirmDialog -SelectedItems @($irrev) -DryRun $false -CreateRestorePoint $false
        Add-UiTest 'Confirmação irreversível retorna True após ciência' ([bool]$ok2)

        # Diálogo de resumo final (fechado pelo timer)
        $t3 = New-Object Windows.Threading.DispatcherTimer
        $t3.Interval = [TimeSpan]::FromMilliseconds(250)
        $t3.Add_Tick({
            $t3.Stop()
            try {
                Add-UiTest 'Diálogo de resumo final abre' ($null -ne $script:ResultDialogWindow)
                $script:ResultDialogWindow.Close()
            } catch { Add-UiTest 'Falha ao abrir resumo final' $false $_.Exception.Message; try { $script:ResultDialogWindow.Close() } catch { } }
        })
        $t3.Start()
        $fakeResult = [pscustomobject]@{ Id = 'x'; Name = 'Item falso baixo risco'; Category = 'Temporary files & thumbnails'; Action = 'DeleteFolderContents'; Success = $true; Skipped = $false; DryRun = $false; FreedBytes = [int64]1048576; DeferredBytes = [int64]0; RemovedFiles = 3; RemovedDirs = 1; SkippedCount = 1; Moved = 0; Message = 'Removed 3 file(s); 1 skipped.'; QuarantinePath = ''; External = $false; Cancelled = $false }
        $fakeSummary = [pscustomobject]@{ DryRun = $false; Cancelled = $false; RestorePoint = [pscustomobject]@{ Requested = $true; Success = $false; Message = 'simulated' }; Results = @($fakeResult); FreedBytes = [int64]1048576; DeferredBytes = [int64]0; RemovedFiles = 3; RemovedDirs = 1; SkippedCount = 1; Succeeded = 1; Failed = 0; QuarantineDir = ''; QuarantinePlannedDir = 'C:\Fake\Q'; ManifestPath = ''; LogFile = 'C:\Fake\log.txt' }
        Show-ResultDialog -Summary $fakeSummary
        Add-UiTest 'Resumo final abre e fecha sem exceção' $true
    }
    catch {
        Add-UiTest 'Exceção no hook de UI' $false ("{0} @ {1}" -f $_.Exception.Message, $_.ScriptStackTrace)
    }
}

try { Start-GimmeMyCSpaceBack -SkipAdminCheck -AutoCloseMs 7000 }
catch { Add-UiTest 'Falha ao iniciar janela principal' $false ("{0} @ {1}" -f $_.Exception.Message, $_.ScriptStackTrace) }
finally { $script:UiTestHook = $null }

Write-Host ''
foreach ($r in $global:UiTestResults) {
    Write-Host ("[{0}] {1}{2}" -f $(if ($r.Passed) { 'PASS' } else { 'FAIL' }), $r.Name, $(if ($r.Detail) { ' — ' + $r.Detail } else { '' })) -ForegroundColor $(if ($r.Passed) { 'Green' } else { 'Red' })
}
$failed = @($global:UiTestResults | Where-Object { -not $_.Passed })
Write-Host ("RESULTADO UI: {0} teste(s), {1} falha(s)." -f $global:UiTestResults.Count, $failed.Count) -ForegroundColor $(if ($failed.Count -eq 0) { 'Green' } else { 'Red' })
if ($failed.Count -gt 0) { exit 1 } else { exit 0 }
