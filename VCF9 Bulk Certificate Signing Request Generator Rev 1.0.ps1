<#
.SYNOPSIS
VCF 9.1 Certificate Inventory and CSR Request CSV Generator

.Author
Michael Molle

.DESCRIPTION
Connects to VCF Operations 9.1 by exchanging a VCF SSO API token for a short-lived
Bearer access token. Queries Fleet Certificate Management for TLS_CERT records,
excludes ESX/ESXi hosts, and exports one csrrequest.csv row per certificate endpoint
(node or VIP). Columns organization through keySize are intentionally blank for an
administrator to complete later.

.SECURITY
The API token is held in memory only and is never written to the log. Token.txt is
read-only input. Use a least-privilege API Client rather than Emergency Access.
#>
[CmdletBinding()]
param([switch]$NoRelaunch)

function Ensure-SelfSignedScriptCertificate([string]$TargetPath) {
    if (!$IsWindows -or !(Test-Path -LiteralPath $TargetPath)) { return $false }
    try {
        $sig = Get-AuthenticodeSignature -FilePath $TargetPath -ErrorAction SilentlyContinue
        if ($sig.Status -eq 'Valid') { return $true }
        $subject = 'CN=VCF91 Certificate Inventory CSR Generator Local Code Signing'
        $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue |
            Where-Object { $_.Subject -eq $subject -and $_.NotAfter -gt (Get-Date).AddDays(30) } |
            Sort-Object NotAfter -Descending | Select-Object -First 1
        if (!$cert) {
            $cert = New-SelfSignedCertificate -Subject $subject -Type CodeSigningCert `
                -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA -KeyLength 2048 `
                -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(3)
        }
        foreach ($storeName in 'TrustedPublisher','Root') {
            $store = [Security.Cryptography.X509Certificates.X509Store]::new($storeName,'CurrentUser')
            try {
                $store.Open('ReadWrite')
                if (!($store.Certificates | Where-Object Thumbprint -eq $cert.Thumbprint)) { $store.Add($cert) }
            } finally { $store.Close() }
        }
        $result = Set-AuthenticodeSignature -FilePath $TargetPath -Certificate $cert -HashAlgorithm SHA256 -ErrorAction Stop
        return $result.Status -in 'Valid','UnknownError'
    } catch {
        Write-Warning "Self-signing failed: $($_.Exception.Message)"
        return $false
    }
}

if (!$NoRelaunch) {
    $null = Ensure-SelfSignedScriptCertificate -TargetPath $PSCommandPath
    $needRelaunch = $PSVersionTable.PSVersion.Major -lt 7 -or [Threading.Thread]::CurrentThread.ApartmentState -ne 'STA'
    if ($needRelaunch) {
        $pwsh = (Get-Command pwsh.exe -ErrorAction SilentlyContinue).Source
        if (!$pwsh) { $pwsh = (Get-Command pwsh -ErrorAction SilentlyContinue).Source }
        if (!$pwsh) { throw 'PowerShell 7 or later is required.' }
        & $pwsh -NoProfile -ExecutionPolicy Bypass -STA -File $PSCommandPath -NoRelaunch
        exit $LASTEXITCODE
    }
}
if ($PSVersionTable.PSVersion.Major -lt 7) { throw 'PowerShell 7 or later is required.' }

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase,System.Xaml,System.Windows.Forms

$script:RunDir = Join-Path (Get-Location) ('VCF91-Certificate-CSR-Run-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Path $script:RunDir -Force | Out-Null
$script:LogFile = Join-Path $script:RunDir ('CertificateCSR-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.log')
$script:Inventory = [System.Collections.ObjectModel.ObservableCollection[object]]::new()
$script:AccessToken = $null
$script:AccessTokenExpires = [datetime]::MinValue
$script:LastCsv = $null
$script:CertificateModels = @()
$script:CsrRequests = [System.Collections.ObjectModel.ObservableCollection[object]]::new()
$script:CsrCsvPath = $null

function DoEvents {
    try { [System.Windows.Threading.Dispatcher]::CurrentDispatcher.Invoke([Action]{},[System.Windows.Threading.DispatcherPriority]::Background) } catch {}
}
function Log([string]$Message,[string]$Level='INFO') {
    $line = "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff') [$Level] $Message"
    Add-Content -LiteralPath $script:LogFile -Value $line
    if ($script:txtLog) { $script:txtLog.AppendText($line + [Environment]::NewLine); $script:txtLog.ScrollToEnd(); DoEvents }
}
function IsIpAddress([string]$Value) {
    $parsed = $null
    return [Net.IPAddress]::TryParse($Value,[ref]$parsed)
}
function NormalizeList($Values) {
    @($Values | ForEach-Object { ([string]$_).Trim().ToLowerInvariant() } | Where-Object { $_ } | Sort-Object -Unique)
}
function Get-FirstProperty($Object,[string[]]$Names) {
    foreach ($name in $Names) {
        if ($null -ne $Object -and $Object.PSObject.Properties.Name -contains $name) {
            $value = $Object.$name
            if ($null -ne $value -and -not [string]::IsNullOrWhiteSpace([string]$value)) { return $value }
        }
    }
    return $null
}
function Read-TokenFile([string]$Path) {
    if (!(Test-Path -LiteralPath $Path)) { throw "Token file not found: $Path" }
    $lines = @(Get-Content -LiteralPath $Path)
    $data = [ordered]@{}
    for ($i=0; $i -lt $lines.Count; $i++) {
        $label = $lines[$i].Trim()
        if ($label -in 'Token','OIDC Issuer','Token Endpoint','Client ID') {
            $value = if ($i + 1 -lt $lines.Count) { $lines[$i+1].Trim().TrimEnd(',') } else { '' }
            $data[$label] = $value
            $i++
        }
    }
    if (!$data['Token'] -or !$data['Token Endpoint']) {
        throw 'Token.txt must contain Token and Token Endpoint label/value pairs.'
    }
    [pscustomobject]@{
        Token = $data['Token']; OidcIssuer = $data['OIDC Issuer'];
        TokenEndpoint = $data['Token Endpoint']; ClientId = $data['Client ID']
    }
}
function Get-WebRequestCommonParameters {
    $parameters = @{
        ErrorAction = 'Stop'
        TimeoutSec = 120
    }
    # VCF appliances commonly use private or self-signed certificates.
    # Server-certificate validation is always skipped for this tool's HTTPS requests.
    $parameters.SkipCertificateCheck = $true
    return $parameters
}
function Get-DeepestExceptionMessage([Exception]$Exception) {
    $messages = [Collections.Generic.List[string]]::new()
    $current = $Exception
    while ($current) {
        if ($current.Message -and !$messages.Contains($current.Message)) { $messages.Add($current.Message) }
        $current = $current.InnerException
    }
    return ($messages -join ' --> ')
}
function Invoke-TokenExchange {
    $endpoint = $txtTokenEndpoint.Text.Trim()
    $apiToken = $pwdApiToken.Password
    if (!$endpoint -or !$apiToken) { throw 'Token Endpoint and API Token are required.' }
    Log "Requesting short-lived VCF SSO access token from $endpoint."
    $parameters = Get-WebRequestCommonParameters
    $body = @{
        grant_type = 'urn:custom:vcf:params:oauth:grant-type:api-token'
        api_token = $apiToken
    }
    # VCF API-token exchange requires grant_type and api_token. Client ID is retained
    # as administrator-supplied metadata, but is not sent unless the endpoint requires it.
    try {
        $json = Invoke-RestMethod -Method Post -Uri $endpoint `
            -ContentType 'application/x-www-form-urlencoded' -Body $body @parameters
        if (!$json.access_token) { throw 'Token response did not contain access_token.' }
        $script:AccessToken = [string]$json.access_token
        $seconds = if ($json.expires_in) { [int]$json.expires_in } else { 1800 }
        $script:AccessTokenExpires = (Get-Date).AddSeconds([Math]::Max(60,$seconds - 60))
        Log "Access token acquired. Usable lifetime is approximately $seconds seconds."
    } catch {
        $detail = Get-DeepestExceptionMessage $_.Exception
        Log "Token exchange detail: $detail" 'ERROR'
        throw "Token exchange failed. $detail"
    }
}
function Ensure-AccessToken {
    if (!$script:AccessToken -or (Get-Date) -ge $script:AccessTokenExpires) { Invoke-TokenExchange }
}
function Get-ApiErrorDetail($ErrorRecord) {
    $parts = [Collections.Generic.List[string]]::new()
    if ($ErrorRecord.Exception.Message) { $parts.Add([string]$ErrorRecord.Exception.Message) }
    if ($ErrorRecord.ErrorDetails -and $ErrorRecord.ErrorDetails.Message) { $parts.Add([string]$ErrorRecord.ErrorDetails.Message) }
    try {
        $response = $ErrorRecord.Exception.Response
        if ($response) {
            if ($response.StatusCode) { $parts.Add("HTTP status: $([int]$response.StatusCode) $($response.StatusCode)") }
            if ($response.ReasonPhrase) { $parts.Add("Reason: $($response.ReasonPhrase)") }
            if ($response.Content) {
                $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                if ($body) { $parts.Add("Response body: $body") }
            }
        }
    } catch {
        $parts.Add("Unable to read HTTP response body: $($_.Exception.Message)")
    }
    return (@($parts | Where-Object { $_ } | Select-Object -Unique) -join ' | ')
}
function Invoke-VcfApi([string]$Method,[string]$Uri,$Body=$null) {
    Ensure-AccessToken
    $parameters = Get-WebRequestCommonParameters
    $headers = @{ Authorization = "Bearer $($script:AccessToken)"; Accept = 'application/json' }
    try {
        if ($null -ne $Body) {
            return Invoke-RestMethod -Method $Method -Uri $Uri -Headers $headers `
                -ContentType 'application/json' -Body ($Body | ConvertTo-Json -Depth 20 -Compress) @parameters
        }
        return Invoke-RestMethod -Method $Method -Uri $Uri -Headers $headers @parameters
    } catch {
        $detail = Get-ApiErrorDetail $_
        Log "VCF Operations API detail: $detail" 'ERROR'
        throw "VCF Operations API request failed. $detail"
    }
}
function Get-CertificateModels {
    $ops = $txtOpsFqdn.Text.Trim().TrimEnd('/')
    if (!$ops) { throw 'VCF Operations FQDN is required.' }
    if ($ops -notmatch '^https?://') { $ops = 'https://' + $ops }
    $all = @(); $page = 0; $pageSize = 1000
    do {
        Log "Querying Fleet Certificate Management TLS inventory page $page."
        $uri = "$ops/suite-api/api/fleet-management/certificate-management/certificates/query?page=$page&pageSize=$pageSize"
        $result = Invoke-VcfApi -Method Post -Uri $uri -Body @{ category='TLS_CERT' }
        $items = @()
        foreach ($property in 'vcfCertificateModels','elements','items','content') {
            if ($result.PSObject.Properties.Name -contains $property -and $null -ne $result.$property) { $items = @($result.$property); break }
        }
        if (!$items.Count -and $result -is [array]) { $items = @($result) }
        $all += $items
        $total = if ($result.pageInfo.totalCount) { [int]$result.pageInfo.totalCount } elseif ($result.totalElements) { [int]$result.totalElements } else { $all.Count }
        $page++
    } while ($all.Count -lt $total -and $items.Count -gt 0)
    Log "VCF Operations returned $($all.Count) certificate inventory record(s)."
    return @($all)
}
function Resolve-Ipv4Fallback([string[]]$DnsNames) {
    $allAddresses = @()
    foreach ($dnsName in @(NormalizeList $DnsNames)) {
        if (!$dnsName -or (IsIpAddress $dnsName)) { continue }
        try {
            $resolved = @(Resolve-DnsName -Name $dnsName -Type A -DnsOnly -ErrorAction Stop |
                Where-Object { $_.IPAddress -and (IsIpAddress ([string]$_.IPAddress)) } |
                ForEach-Object { ([string]$_.IPAddress).Trim() })
            if ($resolved.Count -gt 0) {
                $allAddresses += $resolved
                Log "[$dnsName] Certificate inventory returned no IP SAN; DNS A-record fallback supplied: $($resolved -join ',')."
            } else {
                Log "[$dnsName] Certificate inventory returned no IP SAN and DNS returned no IPv4 A record." 'WARN'
            }
        } catch {
            Log "[$dnsName] Certificate inventory returned no IP SAN and DNS A-record fallback failed: $($_.Exception.Message)" 'WARN'
        }
    }
    return @(NormalizeList $allAddresses)
}
function ConvertTo-CsrRows($Models) {
    $rows = @()
    foreach ($model in @($Models)) {
        $category = [string](Get-FirstProperty $model @('category','certificateCategory'))
        if ($category -and $category -notmatch '^(?i)TLS_CERT$|TLS Certificate') { continue }
        $appliance = [string](Get-FirstProperty $model @('appliance','applianceType','vcfComponent'))
        $display = [string](Get-FirstProperty $model @('displayApplianceType','displayName'))
        if ($appliance -match '(?i)^ESX(I)?(_HOST)?$|ESXI_HOST|VMHOST' -or $display -match '(?i)ESX(I)?\s*Host') {
            Log "Excluded ESX certificate inventory entry: $([string]$model.applianceFqdn)" 'INFO'; continue
        }
        $reported = ([string](Get-FirstProperty $model @('applianceFqdn','componentFqdn','fqdn','hostName'))).Trim().ToLowerInvariant()
        $sanObject = Get-FirstProperty $model @('subjectAlternativeNames','sans','subjectAltNames')
        $dns = @(); $ips = @()
        if ($sanObject) {
            $dns = @(Get-FirstProperty $sanObject @('dns','dnsNames','dnsSans'))
            $ips = @(Get-FirstProperty $sanObject @('ip','ipAddresses','ipSans'))
        }
        $dns = @(NormalizeList $dns); $ips = @(NormalizeList $ips)
        if ($reported) {
            if (IsIpAddress $reported) { $ips += $reported } else { $dns += $reported }
        }
        $dns = @(NormalizeList $dns); $ips = @(NormalizeList $ips)
        $fqdn = if ($reported -and !(IsIpAddress $reported)) { $reported } elseif ($dns.Count) { $dns[0] } else { $reported }
        if (!$fqdn) { Log 'Skipped certificate record because no endpoint FQDN or IP was returned.' 'WARN'; continue }
        if (!(IsIpAddress $fqdn) -and $dns -notcontains $fqdn) { $dns = @(NormalizeList ($dns + $fqdn)) }
        # Preserve every API-returned IP SAN. Only when none are returned, resolve every
        # DNS SAN and include all unique IPv4 A records in the inventory and CSV.
        if ($ips.Count -eq 0 -and $dns.Count -gt 0) { $ips = @(Resolve-Ipv4Fallback $dns) }
        $dns = @(NormalizeList $dns)
        $ips = @(NormalizeList $ips)
        $rows += [pscustomobject][ordered]@{
            applianceFqdn = $fqdn
            appliance = $appliance
            category = 'TLS_CERT'
            commonName = $fqdn
            dnsSans = ($dns -join ',')
            ipSans = ($ips -join ',')
            organization = ''
            organizationalUnit = ''
            country = ''
            state = ''
            locality = ''
            email = ''
            keySize = ''
        }
    }
    @($rows | Sort-Object appliance,applianceFqdn,dnsSans,ipSans -Unique)
}
function Refresh-Inventory {
    $script:Inventory.Clear()
    $models = Get-CertificateModels
    $script:CertificateModels = @($models)
    $rows = @(ConvertTo-CsrRows $models)
    foreach ($row in $rows) { $script:Inventory.Add($row) }
    $gridInventory.Items.Refresh()
    $lblCount.Text = "$($rows.Count) TLS certificate endpoint(s); ESX hosts excluded"
    Log "Prepared $($rows.Count) CSR request row(s). Every returned node/VIP certificate record remains a separate row."
    return $rows
}
function Split-CsvList([string]$Value) {
    return @(NormalizeList @($Value -split '[,;\r\n]+' | Where-Object { $_ -and $_.Trim() }))
}
function Find-CertificateModel($Row) {
    $fqdn = ([string]$Row.applianceFqdn).Trim().ToLowerInvariant()
    $appliance = ([string]$Row.appliance).Trim().ToUpperInvariant()
    $matches = @($script:CertificateModels | Where-Object {
        $modelFqdn = ([string](Get-FirstProperty $_ @('applianceFqdn','componentFqdn','fqdn','hostName'))).Trim().ToLowerInvariant()
        $modelApp = ([string](Get-FirstProperty $_ @('appliance','applianceType','vcfComponent'))).Trim().ToUpperInvariant()
        $modelCategory = ([string](Get-FirstProperty $_ @('category','certificateCategory'))).Trim().ToUpperInvariant()
        $modelCategory -eq 'TLS_CERT' -and $modelFqdn -eq $fqdn -and (!$appliance -or $modelApp -eq $appliance)
    })
    if ($matches.Count -eq 0) {
        # Handle rows where applianceFqdn was selected from DNS SANs because the API endpoint was an IP.
        $matches = @($script:CertificateModels | Where-Object {
            $modelApp = ([string](Get-FirstProperty $_ @('appliance','applianceType','vcfComponent'))).Trim().ToUpperInvariant()
            $sans = Get-FirstProperty $_ @('subjectAlternativeNames','sans','subjectAltNames')
            $modelDns = if ($sans) { @(NormalizeList @(Get-FirstProperty $sans @('dns','dnsNames','dnsSans'))) } else { @() }
            (!$appliance -or $modelApp -eq $appliance) -and $modelDns -contains $fqdn
        })
    }
    if ($matches.Count -ne 1) { return $null }
    return $matches[0]
}
function Validate-CsrCsvRow($Row,[int]$Line) {
    $required = @('applianceFqdn','appliance','category','commonName','dnsSans','organization','organizationalUnit','country','state','locality','keySize')
    $missing = @($required | Where-Object { [string]::IsNullOrWhiteSpace([string]$Row.$_) })
    if ($missing.Count) { throw "CSV line $Line is missing required value(s): $($missing -join ', ')." }
    if (([string]$Row.category).Trim().ToUpperInvariant() -ne 'TLS_CERT') { throw "CSV line $Line category must be TLS_CERT." }
    $size = 0
    if (![int]::TryParse(([string]$Row.keySize).Trim(),[ref]$size) -or $size -notin 2048,3072,4096) {
        throw "CSV line $Line keySize must be 2048, 3072, or 4096."
    }
    if (([string]$Row.country).Trim().Length -ne 2) { throw "CSV line $Line country must be a two-character country code." }
}
function Load-CsrRequestCsv {
    $dialog = [Microsoft.Win32.OpenFileDialog]::new()
    $dialog.Filter = 'CSR request CSV (*.csv)|*.csv|All files (*.*)|*.*'
    if (!$dialog.ShowDialog()) { return }
    $rows = @(Import-Csv -LiteralPath $dialog.FileName)
    if (!$rows.Count) { throw 'The selected CSV contains no data rows.' }
    $expected = @('applianceFqdn','appliance','category','commonName','dnsSans','ipSans','organization','organizationalUnit','country','state','locality','email','keySize')
    $headers = @($rows[0].PSObject.Properties.Name)
    $missingHeaders = @($expected | Where-Object { $headers -notcontains $_ })
    if ($missingHeaders.Count) { throw "The CSV is missing required column(s): $($missingHeaders -join ', ')." }
    $script:CsrRequests.Clear()
    $line = 1
    foreach ($row in $rows) {
        $line++
        $status = 'Ready'
        $detail = ''
        try { Validate-CsrCsvRow $row $line } catch { $status='Invalid'; $detail=$_.Exception.Message }
        $script:CsrRequests.Add([pscustomobject]@{
            applianceFqdn=[string]$row.applianceFqdn; appliance=[string]$row.appliance; category=[string]$row.category
            commonName=[string]$row.commonName; dnsSans=[string]$row.dnsSans; ipSans=[string]$row.ipSans
            organization=[string]$row.organization; organizationalUnit=[string]$row.organizationalUnit; country=[string]$row.country
            state=[string]$row.state; locality=[string]$row.locality; email=[string]$row.email; keySize=[string]$row.keySize
            status=$status; detail=$detail; outputFile=''
        })
    }
    $script:CsrCsvPath = $dialog.FileName
    $gridCsr.Items.Refresh()
    $invalid = @($script:CsrRequests | Where-Object status -eq 'Invalid').Count
    $lblCsrCount.Text = "$($rows.Count) CSV row(s) loaded; $invalid invalid"
    Log "Loaded CSR request CSV: $($dialog.FileName). Rows=$($rows.Count); Invalid=$invalid."
}
function Wait-VcfWorkflowRequest([string]$OpsBase,[string]$RequestId,[int]$TimeoutSeconds=900) {
    if ([string]::IsNullOrWhiteSpace($RequestId)) { throw 'The CSR response did not contain requestId.' }
    $workflowUri = "$OpsBase/suite-api/api/workflows/requests/$RequestId"
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $lastState = ''
    while ((Get-Date) -lt $deadline) {
        $workflow = Invoke-VcfApi -Method Get -Uri $workflowUri
        $state = ([string](Get-FirstProperty $workflow @('state','status','executionStatus'))).Trim().ToUpperInvariant()
        if (!$state) { throw "Workflow $RequestId returned no state. Response: $($workflow | ConvertTo-Json -Depth 30 -Compress)" }
        if ($state -ne $lastState) { Log "CSR workflow $RequestId state: $state"; $lastState=$state }
        if ($state -in 'COMPLETED','COMPLETE','SUCCEEDED','SUCCESS') { return $workflow }
        if ($state -in 'FAILED','ERROR','CANCELLED','CANCELED','ABORTED','TIMEDOUT','TIMED_OUT') {
            $causes = if ($workflow.PSObject.Properties.Name -contains 'errorCause') { @($workflow.errorCause) } else { @() }
            $causeText = if ($causes.Count) { $causes | ConvertTo-Json -Depth 30 -Compress } else { 'No errorCause was returned.' }
            throw "CSR workflow $RequestId ended in state $state. $causeText"
        }
        Start-Sleep -Seconds 3; DoEvents
    }
    throw "Timed out after $TimeoutSeconds seconds waiting for CSR workflow $RequestId. Last state: $lastState"
}
function Get-CsrRecords($Response) {
    foreach ($name in 'certificateSignatureInfo','vcfCsrModels','csrModels','csrs','elements','items','content') {
        if ($null -ne $Response -and $Response.PSObject.Properties.Name -contains $name -and $null -ne $Response.$name) { return @($Response.$name) }
    }
    if ($Response -is [array]) { return @($Response) }
    return @()
}
function Normalize-CsrPem([string]$CsrText) {
    if ([string]::IsNullOrWhiteSpace($CsrText)) { return $null }
    $text = $CsrText.Trim()
    $begin = '-----BEGIN CERTIFICATE REQUEST-----'
    $end = '-----END CERTIFICATE REQUEST-----'
    $beginNew = '-----BEGIN NEW CERTIFICATE REQUEST-----'
    $endNew = '-----END NEW CERTIFICATE REQUEST-----'
    $selectedBegin = if ($text.Contains($beginNew)) { $beginNew } else { $begin }
    $selectedEnd = if ($text.Contains($endNew)) { $endNew } else { $end }
    $start = $text.IndexOf($selectedBegin,[StringComparison]::Ordinal)
    $finish = $text.IndexOf($selectedEnd,[StringComparison]::Ordinal)
    if ($start -lt 0 -or $finish -lt 0 -or $finish -lt $start) { return $null }
    $bodyStart = $start + $selectedBegin.Length
    $body = $text.Substring($bodyStart,$finish-$bodyStart) -replace '\s',''
    if (!$body) { return $null }
    try { $null = [Convert]::FromBase64String($body) } catch { return $null }
    $lines = for ($i=0; $i -lt $body.Length; $i+=64) { $body.Substring($i,[Math]::Min(64,$body.Length-$i)) }
    $pemLines = @($selectedBegin) + @($lines) + @($selectedEnd)
    return ($pemLines -join [Environment]::NewLine)
}
function Download-AllCsrs {
    $ops = $txtOpsFqdn.Text.Trim().TrimEnd('/')
    if (!$ops) { throw 'VCF Operations FQDN is required.' }
    if ($ops -notmatch '^https?://') { $ops='https://' + $ops }
    $dialog = [System.Windows.Forms.FolderBrowserDialog]::new()
    $dialog.Description='Choose the folder where all generated CSR files will be saved.'
    $dialog.UseDescriptionForTitle=$true
    $dialog.SelectedPath=$script:RunDir
    if ($dialog.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) { return }
    $destination=$dialog.SelectedPath
    $sourceRows = @($script:CsrRequests | Where-Object { $_.status -eq 'Success' })
    if (!$sourceRows.Count) { $sourceRows = @($script:Inventory) }
    if (!$sourceRows.Count) { throw 'No completed CSR rows or certificate inventory rows are available.' }
    $downloaded=0; $failed=0
    foreach ($row in $sourceRows) {
        $commonName=([string]$row.commonName).Trim().ToLowerInvariant()
        if (!$commonName) { $commonName=([string]$row.applianceFqdn).Trim().ToLowerInvariant() }
        try {
            Log "[$commonName] Fetching generated CSR by commonName."
            $encoded=[uri]::EscapeDataString($commonName)
            $response=Invoke-VcfApi -Method Get -Uri "$ops/suite-api/api/fleet-management/certificate-management/csrs?commonName=$encoded"
            $records=@(Get-CsrRecords $response)
            $matches=@($records | Where-Object {
                $recordCn=([string](Get-FirstProperty $_ @('commonName','applianceHostname','applianceFqdn'))).Trim().ToLowerInvariant()
                $recordCn -eq $commonName
            })
            if ($matches.Count -eq 0) { throw "No generated CSR was returned for commonName $commonName." }
            if ($matches.Count -gt 1) { Log "[$commonName] API returned $($matches.Count) exact records; using the first record." 'WARN' }
            $csrText=[string](Get-FirstProperty $matches[0] @('csr','certificateSigningRequest','certificateRequest','pem','content'))
            $pem=Normalize-CsrPem $csrText
            if (!$pem) { throw "The CSR record for $commonName did not contain a valid PEM CSR." }
            $fileFqdn=[string](Get-FirstProperty $matches[0] @('commonName','applianceHostname','applianceFqdn'))
            if (!$fileFqdn) { $fileFqdn=$commonName }
            $safeName=($fileFqdn.Trim().ToLowerInvariant() -replace '[^A-Za-z0-9._-]','_')
            $path=Join-Path $destination ($safeName + '.csr')
            Set-Content -LiteralPath $path -Value $pem -Encoding ascii
            $downloaded++
            Log "[$commonName] Downloaded CSR: $path"
        } catch {
            $failed++
            Log "[$commonName] CSR download failed: $($_.Exception.Message)" 'ERROR'
        }
        DoEvents
    }
    [System.Windows.MessageBox]::Show("CSR download complete.`n`nDownloaded: $downloaded`nFailed: $failed`n`n$destination",'CSR download complete','OK',$(if($failed){'Warning'}else{'Information'})) | Out-Null
}
function Save-CsrResponse($Response,$Row,[int]$Index) {
    $safe = ([string]$Row.applianceFqdn -replace '[^A-Za-z0-9._-]','_')
    $base = ('{0:D3}-{1}' -f $Index,$safe)
    $jsonPath = Join-Path $script:RunDir ($base + '-csr-response.json')
    $Response | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $jsonPath -Encoding utf8
    $pem = $null
    if ($Response -is [string] -and $Response -match 'BEGIN (NEW )?CERTIFICATE REQUEST') { $pem=[string]$Response }
    foreach ($name in 'csr','certificateSigningRequest','certificateRequest','pem','content') {
        if (!$pem -and $Response.PSObject.Properties.Name -contains $name -and [string]$Response.$name -match 'BEGIN (NEW )?CERTIFICATE REQUEST') { $pem=[string]$Response.$name }
    }
    if ($pem) {
        $csrPath = Join-Path $script:RunDir ($base + '.csr')
        Set-Content -LiteralPath $csrPath -Value $pem -Encoding ascii
        return $csrPath
    }
    return $jsonPath
}
function Request-CsrsFromCsv {
    if ($script:CsrRequests.Count -eq 0) { throw 'Load a completed csrrequest.csv first.' }
    if (@($script:CsrRequests | Where-Object status -eq 'Invalid').Count) { throw 'Correct all invalid CSV rows before requesting CSRs.' }
    if ($script:CertificateModels.Count -eq 0) {
        Log 'Certificate inventory is not loaded. Pulling inventory to obtain certificateResourceKey values.'
        $null = Refresh-Inventory
    }
    $ops = $txtOpsFqdn.Text.Trim().TrimEnd('/')
    if ($ops -notmatch '^https?://') { $ops='https://' + $ops }
    $uri = "$ops/suite-api/api/fleet-management/certificate-management/csrs"
    $index = 0; $success = 0; $failed = 0
    foreach ($row in @($script:CsrRequests)) {
        $index++
        try {
            $row.status='Matching'; $row.detail='Locating TLS certificate resource key'; $gridCsr.Items.Refresh(); DoEvents
            $model = Find-CertificateModel $row
            if (!$model) { throw "A unique TLS certificate inventory record was not found for $($row.appliance) / $($row.applianceFqdn). Pull inventory and verify the CSV values." }
            $resourceKey = [string](Get-FirstProperty $model @('certificateResourceKey','resourceKey','id'))
            if (!$resourceKey) { throw 'The matched inventory record has no certificateResourceKey.' }
            $dns = @(Split-CsvList $row.dnsSans); $ips = @(Split-CsvList $row.ipSans)
            $payload = [ordered]@{
                certificateId = $resourceKey
                generateCsrSpec = [ordered]@{
                    commonName = ([string]$row.commonName).Trim().ToLowerInvariant()
                    country = ([string]$row.country).Trim().ToUpperInvariant()
                    email = ([string]$row.email).Trim()
                    keySize = 'KEY_' + ([string]$row.keySize).Trim()
                    keyAlgorithm = 'RSA'
                    locality = ([string]$row.locality).Trim()
                    organization = ([string]$row.organization).Trim()
                    orgUnit = ([string]$row.organizationalUnit).Trim()
                    state = ([string]$row.state).Trim()
                    subjectAltNames = [ordered]@{ dns=@($dns); ip=@($ips) }
                }
            }
            $row.status='Requesting'; $row.detail="POST $uri"; $gridCsr.Items.Refresh(); DoEvents
            Log "[$($row.applianceFqdn)] Requesting CSR. ResourceKey=$resourceKey; DNS=$($dns -join ','); IP=$($ips -join ',')."
            $payloadPath = Join-Path $script:RunDir (('{0:D3}-{1}-csr-request.json' -f $index,(([string]$row.applianceFqdn -replace '[^A-Za-z0-9._-]','_'))))
            $payload | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $payloadPath -Encoding utf8
            Log "[$($row.applianceFqdn)] CSR request payload saved: $payloadPath"
            $response = Invoke-VcfApi -Method Post -Uri $uri -Body $payload
            $initialPath = Save-CsrResponse $response $row $index
            $requestId = [string](Get-FirstProperty $response @('requestId','id'))
            $requestState = ([string](Get-FirstProperty $response @('state','status','executionStatus'))).Trim().ToUpperInvariant()
            if (!$requestId) { throw "CSR submission returned no requestId. Response saved: $initialPath" }
            $row.status='Tracking'; $row.detail="RequestId=$requestId; InitialState=$requestState"; $row.outputFile=$initialPath
            $gridCsr.Items.Refresh(); DoEvents
            Log "[$($row.applianceFqdn)] CSR workflow submitted. RequestId=$requestId; InitialState=$requestState."
            $workflow=Wait-VcfWorkflowRequest -OpsBase $ops -RequestId $requestId -TimeoutSeconds 900
            $safeName=([string]$row.applianceFqdn -replace '[^A-Za-z0-9._-]','_')
            $workflowPath=Join-Path $script:RunDir (('{0:D3}-{1}-csr-workflow-completed.json' -f $index,$safeName))
            $workflow | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $workflowPath -Encoding utf8
            $row.status='Success'; $row.detail="CSR workflow completed. RequestId=$requestId"; $row.outputFile=$workflowPath; $success++
            Log "[$($row.applianceFqdn)] CSR workflow completed. RequestId=$requestId; Final response saved: $workflowPath"
        } catch {
            $row.status='Failed'; $row.detail=$_.Exception.Message; $failed++
            Log "[$($row.applianceFqdn)] CSR request failed: $($_.Exception.Message)" 'ERROR'
        }
        $gridCsr.Items.Refresh(); $lblCsrCount.Text="$success succeeded; $failed failed; $($script:CsrRequests.Count-$index) remaining"; DoEvents
    }
    $resultPath = Join-Path $script:RunDir ('CSR-Request-Results-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.csv')
    @($script:CsrRequests) | Export-Csv -LiteralPath $resultPath -NoTypeInformation -Encoding utf8
    $lblCsrCount.Text="$success succeeded; $failed failed"
    Log "CSR batch complete. Completed=$success; Failed=$failed; Results=$resultPath"
    [System.Windows.MessageBox]::Show("CSR batch complete.`n`nCompleted: $success`nFailed: $failed`n`n$resultPath",'CSR batch complete','OK',$(if($failed){'Warning'}else{'Information'})) | Out-Null
}
function Export-CsrCsv {
    if ($script:Inventory.Count -eq 0) { $null = Refresh-Inventory }
    $dialog = [Microsoft.Win32.SaveFileDialog]::new()
    $dialog.Filter = 'CSV files (*.csv)|*.csv'
    $dialog.FileName = 'csrrequest.csv'
    $dialog.InitialDirectory = $script:RunDir
    if (!$dialog.ShowDialog()) { return }
    @($script:Inventory) | Select-Object applianceFqdn,appliance,category,commonName,dnsSans,ipSans,organization,organizationalUnit,country,state,locality,email,keySize |
        Export-Csv -LiteralPath $dialog.FileName -NoTypeInformation -Encoding utf8
    $script:LastCsv = $dialog.FileName
    Log "CSR request CSV exported: $($dialog.FileName)"
    [System.Windows.MessageBox]::Show("Generated $($script:Inventory.Count) row(s).`n`nColumns G through M are intentionally blank for administrator completion.`n`n$($dialog.FileName)",'CSR request CSV generated','OK','Information') | Out-Null
}

$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation" xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
 Title="VCF 9.1 Certificate Inventory and CSR Request Generator v2.7" Height="900" Width="1380" MinWidth="1080"
 WindowStartupLocation="CenterScreen" Background="#050A0D" Foreground="#E6E6E6" FontFamily="Segoe UI">
 <Window.Resources>
  <Style TargetType="TextBlock"><Setter Property="Foreground" Value="#E6E6E6"/><Setter Property="Margin" Value="0,4,8,4"/></Style>
  <Style TargetType="Label"><Setter Property="Foreground" Value="#E6E6E6"/><Setter Property="VerticalContentAlignment" Value="Center"/></Style>
  <Style TargetType="TextBox"><Setter Property="Background" Value="#050A0D"/><Setter Property="Foreground" Value="#E6E6E6"/><Setter Property="BorderBrush" Value="#607D8B"/><Setter Property="Padding" Value="5"/><Setter Property="CaretBrush" Value="#E6E6E6"/></Style>
  <Style TargetType="PasswordBox"><Setter Property="Background" Value="#050A0D"/><Setter Property="Foreground" Value="#E6E6E6"/><Setter Property="BorderBrush" Value="#607D8B"/><Setter Property="Padding" Value="5"/><Setter Property="CaretBrush" Value="#E6E6E6"/></Style>
  <Style TargetType="Button"><Setter Property="Background" Value="#D7DCE2"/><Setter Property="Foreground" Value="#111111"/><Setter Property="BorderBrush" Value="#7F8A96"/><Setter Property="Padding" Value="10,4"/><Setter Property="Margin" Value="4,3,4,3"/><Setter Property="Height" Value="30"/></Style>
  <Style TargetType="GroupBox"><Setter Property="Foreground" Value="#E6E6E6"/><Setter Property="Background" Value="#0A1418"/><Setter Property="BorderBrush" Value="#D7DCE2"/><Setter Property="Margin" Value="6"/><Setter Property="Padding" Value="8"/></Style>
  <Style TargetType="DataGridColumnHeader"><Setter Property="Background" Value="#D7DCE2"/><Setter Property="Foreground" Value="#111111"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Padding" Value="5,3"/><Setter Property="BorderBrush" Value="#7F8A96"/></Style>
  <Style TargetType="DataGrid"><Setter Property="Background" Value="#050A0D"/><Setter Property="Foreground" Value="#E6E6E6"/><Setter Property="RowBackground" Value="#050A0D"/><Setter Property="AlternatingRowBackground" Value="#0A1418"/><Setter Property="GridLinesVisibility" Value="All"/><Setter Property="HorizontalGridLinesBrush" Value="#607D8B"/><Setter Property="VerticalGridLinesBrush" Value="#607D8B"/><Setter Property="BorderBrush" Value="#607D8B"/><Setter Property="HeadersVisibility" Value="Column"/><Setter Property="RowHeaderWidth" Value="0"/><Setter Property="AutoGenerateColumns" Value="False"/><Setter Property="IsReadOnly" Value="True"/></Style>
  <Style TargetType="DataGridRow"><Setter Property="Background" Value="#050A0D"/><Setter Property="Foreground" Value="#E6E6E6"/></Style>
  <Style TargetType="DataGridCell"><Setter Property="Foreground" Value="#E6E6E6"/><Setter Property="Background" Value="Transparent"/><Setter Property="BorderBrush" Value="#607D8B"/></Style>
 </Window.Resources>
 <Grid Margin="12" Background="#050A0D">
  <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="2*"/><RowDefinition Height="1.4*"/><RowDefinition Height="175"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
  <GroupBox Grid.Row="0" Header="VCF Operations and VCF SSO API Token">
   <Grid Margin="4">
    <Grid.ColumnDefinitions><ColumnDefinition Width="120"/><ColumnDefinition Width="1.35*"/><ColumnDefinition Width="150"/><ColumnDefinition Width="1.25*"/><ColumnDefinition Width="145"/></Grid.ColumnDefinitions>
    <Grid.RowDefinitions><RowDefinition Height="36"/><RowDefinition Height="36"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Label Grid.Row="0" Grid.Column="0" Content="Token Endpoint"/><TextBox x:Name="txtTokenEndpoint" Grid.Row="0" Grid.Column="1" Margin="4"/>
    <Label Grid.Row="0" Grid.Column="2" Content="API Token"/><PasswordBox x:Name="pwdApiToken" Grid.Row="0" Grid.Column="3" Margin="4"/>
    <Button x:Name="btnLoadToken" Grid.Row="0" Grid.Column="4" Content="Load Token.txt" MinWidth="130"/>
    <Label Grid.Row="1" Grid.Column="0" Content="Client ID"/><TextBox x:Name="txtClientId" Grid.Row="1" Grid.Column="1" Margin="4"/>
    <Label Grid.Row="1" Grid.Column="2" Content="VCF Operations FQDN"/><TextBox x:Name="txtOpsFqdn" Grid.Row="1" Grid.Column="3" Margin="4" ToolTip="Example: pod01ops01.corp.example.com"/>
    <Button x:Name="btnTest" Grid.Row="1" Grid.Column="4" Content="Test Connection" MinWidth="130"/>
    <TextBlock Grid.Row="2" Grid.Column="1" Grid.ColumnSpan="4" Text="HTTPS certificate validation is automatically skipped. Tokens are held in memory and are never logged or exported." Foreground="#A9BAC8" VerticalAlignment="Center" Margin="6"/>
   </Grid>
  </GroupBox>
  <GroupBox Grid.Row="1" Header="TLS Certificate Inventory (one row per node or VIP)">
   <Grid Background="#050A0D"><Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
    <DockPanel Grid.Row="0"><StackPanel Orientation="Horizontal" DockPanel.Dock="Left"><Button x:Name="btnInventory" Content="Pull Inventory"/><Button x:Name="btnExport" Content="Generate csrrequest.csv"/></StackPanel><TextBlock x:Name="lblCount" Text="No inventory loaded" HorizontalAlignment="Right" VerticalAlignment="Center" Foreground="#A9BAC8"/></DockPanel>
    <DataGrid x:Name="gridInventory" Grid.Row="1" Margin="4" AlternationCount="2">
     <DataGrid.Columns>
      <DataGridTextColumn Header="Appliance FQDN" Binding="{Binding applianceFqdn}" Width="2*"/>
      <DataGridTextColumn Header="Appliance" Binding="{Binding appliance}" Width="1.2*"/>
      <DataGridTextColumn Header="Category" Binding="{Binding category}" Width="110"/>
      <DataGridTextColumn Header="Common Name" Binding="{Binding commonName}" Width="2*"/>
      <DataGridTextColumn Header="DNS SANs" Binding="{Binding dnsSans}" Width="2.3*"/>
      <DataGridTextColumn Header="IP SANs" Binding="{Binding ipSans}" Width="1.3*"/>
     </DataGrid.Columns>
    </DataGrid>
   </Grid>
  </GroupBox>
  <GroupBox Grid.Row="2" Header="Request CSRs from completed CSV">
   <Grid Background="#050A0D"><Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
    <DockPanel Grid.Row="0"><StackPanel Orientation="Horizontal" DockPanel.Dock="Left"><Button x:Name="btnLoadCsrCsv" Content="Load completed csrrequest.csv"/><Button x:Name="btnRequestCsrs" Content="Request CSR for every CSV row"/><Button x:Name="btnDownloadCsrs" Content="Download all generated CSRs"/></StackPanel><TextBlock x:Name="lblCsrCount" Text="No CSR CSV loaded" HorizontalAlignment="Right" VerticalAlignment="Center" Foreground="#A9BAC8"/></DockPanel>
    <DataGrid x:Name="gridCsr" Grid.Row="1" Margin="4" AlternationCount="2">
     <DataGrid.Columns>
      <DataGridTextColumn Header="Appliance FQDN" Binding="{Binding applianceFqdn}" Width="2*"/>
      <DataGridTextColumn Header="Appliance" Binding="{Binding appliance}" Width="1.2*"/>
      <DataGridTextColumn Header="Common Name" Binding="{Binding commonName}" Width="2*"/>
      <DataGridTextColumn Header="Status" Binding="{Binding status}" Width="100"/>
      <DataGridTextColumn Header="Detail" Binding="{Binding detail}" Width="3*"/>
      <DataGridTextColumn Header="Output" Binding="{Binding outputFile}" Width="2*"/>
     </DataGrid.Columns>
    </DataGrid>
   </Grid>
  </GroupBox>
  <GroupBox Grid.Row="3" Header="Run Log"><TextBox x:Name="txtLog" IsReadOnly="True" TextWrapping="NoWrap" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto" Background="#050A0D" Foreground="#E6E6E6" FontFamily="Consolas" FontSize="12"/></GroupBox>
  <DockPanel Grid.Row="4"><TextBlock Text="PowerShell 7 required • No external modules required" Foreground="#7F91A3" VerticalAlignment="Center"/><StackPanel Orientation="Horizontal" HorizontalAlignment="Right"><Button x:Name="btnOpen" Content="Open Output Folder"/><Button x:Name="btnClose" Content="Close"/></StackPanel></DockPanel>
 </Grid>
</Window>
'@

$window = [Windows.Markup.XamlReader]::Parse($xaml)
foreach ($name in 'txtOpsFqdn','txtTokenEndpoint','pwdApiToken','txtClientId','btnLoadToken','btnTest','btnInventory','btnExport','gridInventory','lblCount','btnLoadCsrCsv','btnRequestCsrs','btnDownloadCsrs','gridCsr','lblCsrCount','txtLog','btnOpen','btnClose') {
    Set-Variable -Scope Script -Name $name -Value $window.FindName($name)
}
$gridInventory.ItemsSource = $script:Inventory
$gridCsr.ItemsSource = $script:CsrRequests

$btnLoadToken.Add_Click({
    try {
        $dialog = [Microsoft.Win32.OpenFileDialog]::new(); $dialog.Filter = 'Token text files (*.txt)|*.txt|All files (*.*)|*.*'
        if ($dialog.ShowDialog()) {
            $tokenData = Read-TokenFile $dialog.FileName
            $pwdApiToken.Password = $tokenData.Token
            $txtTokenEndpoint.Text = $tokenData.TokenEndpoint
            $txtClientId.Text = $tokenData.ClientId
            if (!$txtOpsFqdn.Text -and $tokenData.OidcIssuer) { $txtOpsFqdn.Text = ([uri]$tokenData.OidcIssuer).Host }
            Log "Loaded API token metadata from $($dialog.FileName). Token value was not logged."
        }
    } catch { Log $_.Exception.Message 'ERROR'; [System.Windows.MessageBox]::Show($_.Exception.Message,'Load Token.txt failed','OK','Error') | Out-Null }
})
$btnTest.Add_Click({
    try { Invoke-TokenExchange; [System.Windows.MessageBox]::Show('VCF SSO token exchange succeeded.','Connection successful','OK','Information') | Out-Null }
    catch { Log $_.Exception.Message 'ERROR'; [System.Windows.MessageBox]::Show($_.Exception.Message,'Connection failed','OK','Error') | Out-Null }
})
$btnInventory.Add_Click({
    try { $btnInventory.IsEnabled=$false; $btnExport.IsEnabled=$false; $null=Refresh-Inventory }
    catch { Log $_.Exception.Message 'ERROR'; [System.Windows.MessageBox]::Show($_.Exception.Message,'Inventory failed','OK','Error') | Out-Null }
    finally { $btnInventory.IsEnabled=$true; $btnExport.IsEnabled=$true }
})
$btnExport.Add_Click({
    try { $btnInventory.IsEnabled=$false; $btnExport.IsEnabled=$false; Export-CsrCsv }
    catch { Log $_.Exception.Message 'ERROR'; [System.Windows.MessageBox]::Show($_.Exception.Message,'CSV generation failed','OK','Error') | Out-Null }
    finally { $btnInventory.IsEnabled=$true; $btnExport.IsEnabled=$true }
})
$btnLoadCsrCsv.Add_Click({
    try { Load-CsrRequestCsv }
    catch { Log $_.Exception.Message 'ERROR'; [System.Windows.MessageBox]::Show($_.Exception.Message,'Load CSR CSV failed','OK','Error') | Out-Null }
})
$btnRequestCsrs.Add_Click({
    try { $btnRequestCsrs.IsEnabled=$false; $btnLoadCsrCsv.IsEnabled=$false; Request-CsrsFromCsv }
    catch { Log $_.Exception.Message 'ERROR'; [System.Windows.MessageBox]::Show($_.Exception.Message,'CSR request failed','OK','Error') | Out-Null }
    finally { $btnRequestCsrs.IsEnabled=$true; $btnLoadCsrCsv.IsEnabled=$true }
})
$btnDownloadCsrs.Add_Click({
    try { $btnDownloadCsrs.IsEnabled=$false; Download-AllCsrs }
    catch { Log $_.Exception.Message 'ERROR'; [System.Windows.MessageBox]::Show($_.Exception.Message,'CSR download failed','OK','Error') | Out-Null }
    finally { $btnDownloadCsrs.IsEnabled=$true }
})
$btnOpen.Add_Click({ try { Invoke-Item $script:RunDir } catch { Log $_.Exception.Message 'WARN' } })
$btnClose.Add_Click({ $window.Close() })

Log "Script v2.7 started. Output folder: $script:RunDir"
Log 'HTTPS certificate validation is always skipped. If the API returns no IP SANs, all DNS SANs are resolved and all unique IPv4 A records are included.'
Log 'Columns G-M (organization, organizationalUnit, country, state, locality, email, keySize) will be left blank.'
$window.ShowDialog() | Out-Null

# SIG # Begin signature block
# MIIGGQYJKoZIhvcNAQcCoIIGCjCCBgYCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDuh74JqzT/dPO8
# +nl5F/Vrdhh5didoq8fh3TAuDYbI16CCA2IwggNeMIICRqADAgECAhAYN230KQBR
# v0B4bmyTY+xyMA0GCSqGSIb3DQEBCwUAMEcxRTBDBgNVBAMMPFZDRjkxIENlcnRp
# ZmljYXRlIEludmVudG9yeSBDU1IgR2VuZXJhdG9yIExvY2FsIENvZGUgU2lnbmlu
# ZzAeFw0yNjA3MjAxNzAzMDdaFw0yOTA3MjAxNzEzMDdaMEcxRTBDBgNVBAMMPFZD
# RjkxIENlcnRpZmljYXRlIEludmVudG9yeSBDU1IgR2VuZXJhdG9yIExvY2FsIENv
# ZGUgU2lnbmluZzCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKmaDPmQ
# TydRW8LP8Wm7b2Zkkz1griP96qc/kM7Hc2Ie5Z1c1kwn4fvOCJ9+A178sNDjlktK
# 7QNP6QGdr0Qcrj2xBhZJ2szTF/pzd1IHglITbd0RLa5jTL/VmxFhLf+3lPHReTsA
# yOEbAk8k4pZqoan65l+ZuhlGFHtCM4ZjPgnb67lm/DC7d0p1ZBF8cKl4COIZ8rdY
# obX+kNId2srIqipwRJfl8Z2tTHH50LTSSughxWG1x7kURQTXripoCskhD0pcJEz3
# heCgfaCCYnfKERM3NX72vvsWSax25VIbcprQXzxDeY8HEuVp0loOTtGlAw7W5YVm
# qdBlSQooyZeDuJUCAwEAAaNGMEQwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoG
# CCsGAQUFBwMDMB0GA1UdDgQWBBQLRP1aB7QjwI4EDerdZHCLlCEZ+TANBgkqhkiG
# 9w0BAQsFAAOCAQEAJvxsGHUxveki6EyCTMX2N3Pw35WuZL0AjWFu5W0NyCiAcsvW
# kCh6Z4ciUafQKKd3u6sWjEV0Mu6sdOn3G6uEvq/v9WatQVQydyxRMNPhwJfM9c1e
# WZIhQXZH5M3luYxqW57wjolKb375/2ak7LjJ1LAjZnqjOeMUgRZ6KgMkfQlZpYGa
# g97uIMlxclb2oW9PRhER+0AMbCK132xqnYvK2Jv64gcw+0aTfFk803G3rLHzutR2
# UVrsMMJcqpc82zMmVj7GvZZobDzvPZWfWb7TwNTs+tXft7RpQcA2NDQmqq3XIbpl
# EY27tpgbYvk/F0b33Ixz8ycpFEpDHRUXQBqzSzGCAg0wggIJAgEBMFswRzFFMEMG
# A1UEAww8VkNGOTEgQ2VydGlmaWNhdGUgSW52ZW50b3J5IENTUiBHZW5lcmF0b3Ig
# TG9jYWwgQ29kZSBTaWduaW5nAhAYN230KQBRv0B4bmyTY+xyMA0GCWCGSAFlAwQC
# AQUAoIGEMBgGCisGAQQBgjcCAQwxCjAIoAKAAKECgAAwGQYJKoZIhvcNAQkDMQwG
# CisGAQQBgjcCAQQwHAYKKwYBBAGCNwIBCzEOMAwGCisGAQQBgjcCARUwLwYJKoZI
# hvcNAQkEMSIEINVE/8xt09JB+he8BEMtqQBixvw5B4tX3yRXjWc+UxE4MA0GCSqG
# SIb3DQEBAQUABIIBAJeFlv50Bvtm1BPLFtLbzudviEiLCnER/zXf5haioMrnAViJ
# 1KqNSVlYALIkoB3CzARa97WbTCdIrpyjJXyQ1TqF7s5Uo/D6UgznhluBYECexI6V
# 5OonMCQt0gtNrFtlMN/WADsZzgf84DiNzGXQmunn0GUBJrSLf2lHSQgf5DEzyHMH
# 3gz0AIfOsApci8M1lrYdRrNHSvnF/frCXkIGhY8A/szphIMKvvucvQC1xB+HPNYO
# kJNlrW8A9YJYUaJmiK+8fixSrT2bJbDkpTef5hF9LwPhBEj05QDB/aNoDU+mtMzC
# qG17rfrhurL/9vnJuW8yumo1nwXiqXhl12h2fGg=
# SIG # End signature block
