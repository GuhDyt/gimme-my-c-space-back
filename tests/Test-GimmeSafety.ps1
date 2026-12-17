#requires -Version 5.1
<#
    Testes de segurança do Gimme My C: Space Back.
    TODOS os testes de exclusão/quarentena usam SOMENTE pastas falsas criadas em %TEMP%\GimmeMyCSpaceBack-Tests-*.
    Nenhum arquivo real do sistema, Lixeira, DISM, powercfg, Docker ou ponto de restauração é executado.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$scriptPath = Join-Path (Split-Path -Parent $here) 'gimme.ps1'
. $scriptPath -NoLaunch

$results = New-Object System.Collections.Generic.List[object]
function Add-TestResult {
    param([string]$Name, [bool]$Passed, [string]$Detail = '')
    $results.Add([pscustomobject]@{ Name = $Name; Passed = $Passed; Detail = $Detail }) | Out-Null
    $tag = if ($Passed) { 'PASS' } else { 'FAIL' }
    Write-Host ("[{0}] {1}{2}" -f $tag, $Name, $(if ($Detail) { ' — ' + $Detail } else { '' })) -ForegroundColor $(if ($Passed) { 'Green' } else { 'Red' })
}
function Assert-True {
    param([string]$Name, [bool]$Condition, [string]$Detail = '')
    Add-TestResult -Name $Name -Passed $Condition -Detail $Detail
}
function Invoke-TestCleanupJob {
    param([object[]]$Items, [bool]$DryRun, [string]$LogFile, [string]$QuarantineRoot)
    $state = [hashtable]::Synchronized(@{ Kind = 'Cleanup'; Progress = 0.0; Status = ''; Done = $false; CancelRequested = $false; Cancelled = $false; Error = ''; Result = $null })
    $payload = @{ Kind = 'Cleanup'; Items = @($Items); DryRun = $DryRun; CreateRestorePoint = $false; LogFile = $LogFile; QuarantineRoot = $QuarantineRoot }
    Start-WorkerJob -Kind 'Cleanup' -Payload $payload -State $state
    $job = $script:CurrentJob
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while (-not $job.State.Done -and $sw.Elapsed.TotalSeconds -lt 90) { Start-Sleep -Milliseconds 80 }
    $err = ''
    try { [void]$job.PowerShell.EndInvoke($job.Async) } catch { $err = $_.Exception.Message }
    try { $job.PowerShell.Dispose() } catch { }
    $script:CurrentJob = $null
    if ($err -and -not $job.State.Error) { $job.State.Error = $err }
    return $job.State
}

# ============ Testes puros (sem tocar no sistema) ============
Assert-True 'Conversão de tamanho DISM (GB)' ((Convert-SizeTextToBytes '1.14 GB') -eq [int64](1.14 * 1GB)) (Format-Bytes (Convert-SizeTextToBytes '1.14 GB'))
Assert-True 'Conversão de tamanho DISM (MB)' ((Convert-SizeTextToBytes '24.19 MB') -eq [int64][Math]::Round(24.19 * 1MB)) (Format-Bytes (Convert-SizeTextToBytes '24.19 MB'))

$sampleDism = @"
Component Store (WinSxS) Information:
Windows Explorer Reported Size of Component Store : 7.71 GB
Actual Size of Component Store : 7.57 GB
    Shared with Windows : 6.25 GB
    Backups and Disabled Features : 1.14 GB
    Cache and Temporary Data : 24.19 MB
Number of Reclaimable Packages : 3
Component Store Cleanup Recommended : Yes
The operation completed successfully.
"@
$an = Get-DismAnalysis $sampleDism
Assert-True 'Parse DISM: recomendação, pacotes e bytes' ($an.Found -and $an.Recommended -and $an.Packages -eq 3 -and $an.Bytes -gt 1GB) ("bytes={0}; packages={1}" -f (Format-Bytes $an.Bytes), $an.Packages)

$cfg = Get-ProtectionConfig
Assert-True 'Caminho protegido: C:\Windows\System32 (árvore proibida) bloqueado' (-not (Test-PathSafeForRemoval -Path (Join-Path $cfg.SystemRoot 'System32\drivers\etc\hosts') -AllowedRoot (Join-Path $cfg.SystemRoot 'System32') -Config $cfg).Ok)
Assert-True 'Caminho protegido: raiz C:\ bloqueada' (-not (Test-PathSafeForRemoval -Path 'C:\' -AllowedRoot 'C:\' -Config $cfg -AllowContentsRoot).Ok)
Assert-True 'Caminho protegido: C:\Windows bloqueado mesmo como conteúdo' (-not (Test-PathSafeForRemoval -Path $cfg.SystemRoot -AllowedRoot $cfg.SystemRoot -Config $cfg -AllowContentsRoot).Ok)
Assert-True 'Caminho protegido: raiz Program Files bloqueada como alvo' (-not (Test-PathSafeForRemoval -Path (Get-NormalizedPath $env:ProgramFiles) -AllowedRoot $env:ProgramFiles -Config $cfg).Ok)
Assert-True 'Caminho protegido: pasta pessoal (Documents) bloqueada como alvo direto' (-not (Test-PathSafeForRemoval -Path (Get-KnownUserFolder 'Documents') -AllowedRoot (Get-KnownUserFolder 'Documents') -Config $cfg).Ok)
Assert-True 'Caminho fora da raiz permitida bloqueado' (-not (Test-PathSafeForRemoval -Path (Join-Path $cfg.SystemRoot 'Temp\x.tmp') -AllowedRoot (Join-Path $cfg.LocalAppData 'Temp') -Config $cfg).Ok)

# Regra de correspondência de apps instalados (usada nas sobras)
$inv = [pscustomobject]@{
    Tokens = [System.Collections.Generic.HashSet[string]]::new([string[]]@('discord','google','chrome'))
    DisplayNorms = [System.Collections.Generic.HashSet[string]]::new([string[]]@('discord','googlechrome'))
    InstallLocations = [string[]]@('C:\Program Files\Google\Chrome\Application')
}
Assert-True 'Sobra: pasta que coincide com app instalado NÃO é candidata' (Test-FolderMatchesInstalled -FolderPath 'C:\Program Files\Google' -FolderName 'Google' -Inventory $inv)
Assert-True 'Sobra: subpasta de InstallLocation NÃO é candidata' (Test-FolderMatchesInstalled -FolderPath 'C:\Program Files\Google\Chrome\Application\Cache' -FolderName 'Cache' -Inventory $inv)
Assert-True 'Sobra: pasta desconhecida É candidata' (-not (Test-FolderMatchesInstalled -FolderPath 'C:\ProgramData\AppDesconhecido' -FolderName 'AppDesconhecido' -Inventory $inv))

# ============ Testes em pastas falsas ============
$testRoot = Join-Path $env:TEMP ('GimmeMyCSpaceBack-Tests-' + [guid]::NewGuid().ToString('N'))
$junction = $null
$lockStream = $null
try {
    [void][IO.Directory]::CreateDirectory($testRoot)
    $cache = Join-Path $testRoot 'allowed\cache'
    $filesDir = Join-Path $testRoot 'allowed\files'
    $personal = Join-Path $testRoot 'allowed\personal'
    $victim = Join-Path $testRoot 'victim'
    foreach ($d in @((Join-Path $cache 'sub'), $filesDir, $personal, $victim)) { [void][IO.Directory]::CreateDirectory($d) }
    [IO.File]::WriteAllText((Join-Path $cache 'a.tmp'), ('A' * 1000))
    [IO.File]::WriteAllText((Join-Path $cache 'sub\b.tmp'), ('B' * 2000))
    $lockedFile = Join-Path $cache 'locked.tmp'
    [IO.File]::WriteAllText($lockedFile, ('L' * 500))
    [IO.File]::WriteAllText((Join-Path $victim 'keep.txt'), ('V' * 300))
    [IO.File]::WriteAllText((Join-Path $filesDir 'x.log'), ('X' * 400))
    [IO.File]::WriteAllText((Join-Path $filesDir 'y.log'), ('Y' * 600))
    [IO.File]::WriteAllText((Join-Path $personal 'project.bin'), ('P' * 1200))
    [void][IO.Directory]::CreateDirectory((Join-Path $personal 'oldfolder'))
    [IO.File]::WriteAllText((Join-Path $personal 'oldfolder\data.txt'), ('D' * 700))

    # Junction (se permitido) para testar que NUNCA é seguida
    $junctionCreated = $false
    $junction = Join-Path $cache 'link_para_victim'
    try {
        $null = & cmd.exe /c mklink /J "`"$junction`"" "`"$victim`"" 2>&1
        $junctionCreated = (Test-Path -LiteralPath $junction)
    } catch { $junctionCreated = $false }
    Add-TestResult -Name 'Criação de junction falsa para teste' -Passed $junctionCreated -Detail $(if ($junctionCreated) { 'mklink /J ok' } else { 'não foi possível criar junction neste ambiente; teste de link será limitado' })

    $fakeAllowed = Join-Path $testRoot 'allowed'
    Assert-True 'Caminho falso dentro da raiz permitida é aprovado' ((Test-PathSafeForRemoval -Path (Join-Path $cache 'a.tmp') -AllowedRoot $cache -Config $cfg).Ok)
    if ($junctionCreated) {
        Assert-True 'Junction é bloqueada como alvo de remoção' (-not (Test-PathSafeForRemoval -Path $junction -AllowedRoot $cache -Config $cfg).Ok)
    }

    $mkItem = {
        param($Name, $Targets, $AllowedRoot, $Bytes, $Action, $CanDelete = 'Yes', $Risk = 'Low', [bool]$Irreversible = $false)
        New-ScanItem -Category 'Teste' -Name $Name -Path $Targets[0] -Targets $Targets -AllowedRoot $AllowedRoot -Bytes $Bytes -CanDelete $CanDelete -Risk $Risk `
            -What 'Item falso de teste' -Consequence 'Nenhuma' -Recoverable 'Teste' -Certainty 'Alta' -Reason 'Teste' -Action $Action -PreselectRequested $false -Irreversible $Irreversible
    }
    $items = @(
        (& $mkItem 'Cache falso' @($cache) $cache 3500 'DeleteFolderContents' 'Yes' 'Low')
        (& $mkItem 'Arquivos falsos' @((Join-Path $filesDir 'x.log'), (Join-Path $filesDir 'y.log')) $filesDir 1000 'DeleteFiles' 'Yes' 'Low')
        (& $mkItem 'Pessoal falso (arquivo)' @((Join-Path $personal 'project.bin')) $personal 1200 'QuarantinePaths' 'With care' 'Medium')
        (& $mkItem 'Pessoal falso (pasta)' @((Join-Path $personal 'oldfolder')) $personal 700 'QuarantinePaths' 'With care' 'Medium')
        (& $mkItem 'Fora da raiz (malicioso)' @((Join-Path $victim 'keep.txt')) $cache 300 'DeleteFiles' 'Yes' 'Low')
        (& $mkItem 'Caminho protegido do sistema' @((Join-Path $cfg.SystemRoot 'System32\drivers\etc\hosts')) (Join-Path $cfg.SystemRoot 'System32') 100 'DeleteFiles' 'Yes' 'Low')
    )

    # ---- Dry run: nada pode mudar ----
    $logDry = Join-Path $testRoot 'dry.log'; $qDry = Join-Path $testRoot 'QuarantineDry'
    $stDry = Invoke-TestCleanupJob -Items $items -DryRun $true -LogFile $logDry -QuarantineRoot $qDry
    $sumDry = $stDry.Result
    Add-TestResult 'Dry run: job concluiu sem erro' (($null -ne $sumDry) -and -not $stDry.Error) ([string]$stDry.Error)
    Add-TestResult 'Dry run: nenhum arquivo falso foi apagado' ((Test-Path (Join-Path $cache 'a.tmp')) -and (Test-Path (Join-Path $filesDir 'x.log')) -and (Test-Path (Join-Path $personal 'project.bin')))
    Add-TestResult 'Dry run: nenhuma quarentena foi criada' (-not (Test-Path $qDry))
    Add-TestResult 'Dry run: log registra DRY-RUN' ((Test-Path $logDry) -and ((Get-Content -Raw $logDry) -match 'DRY-RUN'))
    Add-TestResult 'Dry run: soma liberada > 0 e quarentena > 0 (estimativas)' ($sumDry.FreedBytes -gt 0 -and $sumDry.DeferredBytes -gt 0) ("freed={0}; deferred={1}" -f $sumDry.FreedBytes, $sumDry.DeferredBytes)

    # ---- Ações pesadas em dry run: nenhum comando real deve rodar ----
    $heavyItems = @(
        New-ScanItem -Category 'Teste' -Name 'DISM falso' -Path 'dism' -Bytes 1000 -CanDelete 'With care' -Risk 'High' -What 'x' -Consequence 'x' -Recoverable 'x' -Action 'DismCleanup' -Irreversible $true
        New-ScanItem -Category 'Teste' -Name 'Lixeira falsa' -Path 'rb' -Bytes 2000 -CanDelete 'With care' -Risk 'High' -What 'x' -Consequence 'x' -Recoverable 'x' -Action 'EmptyRecycleBin' -Irreversible $true
        New-ScanItem -Category 'Teste' -Name 'Hibernação falsa' -Path 'hib' -Bytes 3000 -CanDelete 'With care' -Risk 'Medium' -What 'x' -Consequence 'x' -Recoverable 'x' -Action 'DisableHibernate'
        New-ScanItem -Category 'Teste' -Name 'Windows.old falso' -Path 'old' -Bytes 4000 -CanDelete 'With care' -Risk 'Medium' -What 'x' -Consequence 'x' -Recoverable 'x' -Action 'OpenDiskCleanup' -Irreversible $true
        New-ScanItem -Category 'Teste' -Name 'Docker falso' -Path 'docker' -Bytes 5000 -CanDelete 'Yes' -Risk 'Low' -What 'x' -Consequence 'x' -Recoverable 'x' -Action 'DockerPrune'
    )
    $logHeavy = Join-Path $testRoot 'heavy-dry.log'; $qHeavy = Join-Path $testRoot 'QuarantineHeavyDry'
    $stHeavy = Invoke-TestCleanupJob -Items $heavyItems -DryRun $true -LogFile $logHeavy -QuarantineRoot $qHeavy
    Add-TestResult 'Dry run: ações pesadas (DISM/Lixeira/hibernação/Windows.old/Docker) são apenas simuladas' (($null -ne $stHeavy.Result) -and $stHeavy.Result.Results.Count -eq 5 -and @($stHeavy.Result.Results | Where-Object { -not $_.DryRun }).Count -eq 0 -and -not (Test-Path $qHeavy)) ("resultados={0}" -f $stHeavy.Result.Results.Count)

    # ---- Execução real em pastas falsas ----
    $lockStream = [IO.File]::Open($lockedFile, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    $logReal = Join-Path $testRoot 'real.log'; $qReal = Join-Path $testRoot 'QuarantineReal'
    $stReal = Invoke-TestCleanupJob -Items $items -DryRun $false -LogFile $logReal -QuarantineRoot $qReal
    $sumReal = $stReal.Result
    Add-TestResult 'Execução falsa: job concluiu sem erro' (($null -ne $sumReal) -and -not $stReal.Error) ([string]$stReal.Error)

    $resCache = $sumReal.Results | Where-Object { $_.Name -eq 'Cache falso' }
    $resFiles = $sumReal.Results | Where-Object { $_.Name -eq 'Arquivos falsos' }
    $resOutside = $sumReal.Results | Where-Object { $_.Name -eq 'Fora da raiz (malicioso)' }
    $resSys = $sumReal.Results | Where-Object { $_.Name -eq 'Caminho protegido do sistema' }
    Add-TestResult 'Cache falso: a.tmp e sub\b.tmp removidos' ((-not (Test-Path (Join-Path $cache 'a.tmp'))) -and (-not (Test-Path (Join-Path $cache 'sub\b.tmp'))))
    Add-TestResult 'Arquivo em uso (locked.tmp) foi pulado, sem travar' ((Test-Path $lockedFile) -and $resCache.SkippedCount -ge 1) ("ignorados no item={0}" -f $resCache.SkippedCount)
    Add-TestResult 'Arquivos falsos x.log/y.log removidos' ((-not (Test-Path (Join-Path $filesDir 'x.log'))) -and (-not (Test-Path (Join-Path $filesDir 'y.log'))))
    if ($junctionCreated) {
        Add-TestResult 'Junction NÃO foi seguida: vítima fora da raiz permanece intacta' ((Test-Path (Join-Path $victim 'keep.txt')) -and $resCache.SkippedCount -ge 2) ("vítima existe={0}" -f (Test-Path (Join-Path $victim 'keep.txt')))
    }
    Add-TestResult 'Alvo fora da raiz permitida foi bloqueado e vítima permanece' ((Test-Path (Join-Path $victim 'keep.txt')) -and $resOutside.SkippedCount -ge 1 -and -not $resOutside.Success)
    $hostsPath = Join-Path $cfg.SystemRoot 'System32\drivers\etc\hosts'
    Add-TestResult 'Caminho protegido do sistema foi bloqueado (hosts intacto)' ((Test-Path $hostsPath) -and $resSys.SkippedCount -ge 1 -and -not $resSys.Success)

    Add-TestResult 'Arquivo pessoal falso foi para quarentena (origem some)' (-not (Test-Path (Join-Path $personal 'project.bin')))
    Add-TestResult 'Pasta pessoal falsa foi para quarentena (origem some)' (-not (Test-Path (Join-Path $personal 'oldfolder')))
    $qRun = Get-ChildItem -LiteralPath $qReal -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
    Add-TestResult 'Quarentena contém 2 itens movidos + manifest.json' ($null -ne $qRun -and (Test-Path (Join-Path $qRun.FullName 'manifest.json')) -and @(Get-ChildItem -LiteralPath $qRun.FullName -Force | Where-Object { $_.Name -ne 'manifest.json' }).Count -eq 2) $(if ($qRun) { $qRun.FullName } else { 'sem pasta' })
    if ($qRun) {
        $manifest = Get-Content -Raw -LiteralPath (Join-Path $qRun.FullName 'manifest.json') | ConvertFrom-Json
        Add-TestResult 'Manifesto registra Origem/Destino dos 2 itens' (@($manifest.Items).Count -eq 2 -and @($manifest.Items | Where-Object { $_.OriginalPath -and $_.QuarantinePath -and $_.Bytes -gt 0 }).Count -eq 2)
    }
    $expectedFreed = [int64]1000 + 2000 + 400 + 600
    Add-TestResult 'Espaço liberado conta somente o que foi realmente removido' ($sumReal.FreedBytes -eq $expectedFreed) ("esperado={0}; obtido={1}" -f $expectedFreed, $sumReal.FreedBytes)
    Add-TestResult 'Quarentena não conta como espaço liberado agora' ($sumReal.DeferredBytes -eq [int64](1200 + 700)) ("deferred={0}" -f $sumReal.DeferredBytes)
    Add-TestResult 'Log real registra ações, ignorados e quarentena' ((Test-Path $logReal) -and ((Get-Content -Raw $logReal) -match 'QUARANTINE:') -and ((Get-Content -Raw $logReal) -match 'SKIPPED') -and ((Get-Content -Raw $logReal) -match 'CLEANUP COMPLETED'))
    $lockStream.Dispose(); $lockStream = $null
}
catch {
    Add-TestResult -Name 'Exceção inesperada nos testes' -Passed $false -Detail ("{0} @ {1}" -f $_.Exception.Message, $_.ScriptStackTrace)
}
finally {
    if ($lockStream) { try { $lockStream.Dispose() } catch { } }
    if ($junction -and (Test-Path -LiteralPath $junction)) { try { [IO.Directory]::Delete($junction, $false) } catch { } }
    if (Test-Path -LiteralPath $testRoot) { try { Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction Stop } catch { Write-Host ("Aviso: não foi possível limpar pasta de teste {0}: {1}" -f $testRoot, $_.Exception.Message) -ForegroundColor Yellow } }
}

$failed = @($results | Where-Object { -not $_.Passed })
Write-Host ''
Write-Host ("RESULTADO: {0} teste(s), {1} falha(s)." -f $results.Count, $failed.Count) -ForegroundColor $(if ($failed.Count -eq 0) { 'Green' } else { 'Red' })
if ($failed.Count -gt 0) { exit 1 } else { exit 0 }
