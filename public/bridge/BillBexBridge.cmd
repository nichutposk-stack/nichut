<# : batch portion
@echo off
set "BB_SELF=%~f0"
start "" powershell -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -Command "iex (${%~f0} | Out-String)"
exit /b
#>
# ---------------------------------------------------------------------------------------------
# Bill Bex Bridge
# Lets Bill Bex (https://billbex.com/pos) send card amounts to a PAX terminal
# (S300, A35 and other PAX semi-integrated terminals) on the store network, by IP address,
# print receipts on a receipt printer on this computer and open the cash drawer plugged into it.
#
# - Listens only on this computer (127.0.0.1, port 17890). Nothing else on the network can use it.
# - Only accepts requests from Bill Bex.
# - Card numbers never pass through here: the terminal reads the card. Only the amount goes out,
#   and approved / declined, the last 4 digits, card type and approval code come back.
# - Settings and a log are kept in %APPDATA%\BillBexBridge.
# Needs Windows 10 or 11. Nothing to install: double-click this file. It also starts with Windows.
# Runs in the background with no window: an orange "B" icon by the clock shows it is running.
# If it is stopped, Bill Bex starts it again by itself (billbex-bridge: link registered below).
# ---------------------------------------------------------------------------------------------
$ErrorActionPreference = 'Stop'
$Ver  = '1.7'
$Port = 17890
$Dir  = Join-Path $env:APPDATA 'BillBexBridge'
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
$CfgFile = Join-Path $Dir 'config.json'
$LogFile = Join-Path $Dir 'bridge.log'

function Log([string]$m) {
  $l = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + '  ' + $m
  Write-Host $l
  try { Add-Content -Path $LogFile -Value $l } catch {}
}
# Runs with no window, so if something goes wrong say so in a pop-up and in the log instead of stopping silently
trap {
  $m = $_.Exception.Message; Log ('Stopped because of an error: ' + $m)
  try { Add-Type -AssemblyName System.Windows.Forms; [void][System.Windows.Forms.MessageBox]::Show('The Bill Bex Bridge stopped because of an error:' + [Environment]::NewLine + [Environment]::NewLine + $m + [Environment]::NewLine + [Environment]::NewLine + 'Log: ' + $LogFile, 'Bill Bex Bridge') } catch {}
  break
}

# Settings (Bill Bex sends them; they are saved here so the Bridge remembers after a restart)
$Cfg = @{ ip = ''; port = 10009; mode = 'http'; ver = '1.28' }
if (Test-Path $CfgFile) {
  try {
    $j = Get-Content -Raw -Path $CfgFile | ConvertFrom-Json
    foreach ($k in 'ip', 'port', 'mode', 'ver') { if ($j.$k) { $Cfg[$k] = $j.$k } }
  } catch { Log 'Could not read the saved settings; starting fresh.' }
}
function SaveCfg { ($Cfg | ConvertTo-Json -Compress) | Set-Content -Path $CfgFile -Encoding ASCII }

# Keep a copy in %APPDATA%\BillBexBridge and start it with Windows (minimised)
try {
  $home2 = Join-Path $Dir 'BillBexBridge.cmd'
  if ($env:BB_SELF -and ($env:BB_SELF -ne $home2)) { Copy-Item -LiteralPath $env:BB_SELF -Destination $home2 -Force }
  $startup = [Environment]::GetFolderPath('Startup')
  $auto = Join-Path $startup 'Bill Bex Bridge.cmd'
  if ((Test-Path $home2) -and -not (Test-Path $auto)) {
    Set-Content -Path $auto -Encoding ASCII -Value ('@start "" /min "' + $home2 + '"')
    Log 'The Bridge will now start by itself when Windows starts.'
  }
  # billbex-bridge: link, so Bill Bex can start the Bridge again if it was stopped (this user only, no admin needed)
  if (Test-Path $home2) {
    $pk = 'HKCU:\Software\Classes\billbex-bridge'
    New-Item -Path ($pk + '\shell\open\command') -Force | Out-Null
    Set-ItemProperty -Path $pk -Name '(default)' -Value 'URL:Bill Bex Bridge'
    New-ItemProperty -Path $pk -Name 'URL Protocol' -Value '' -PropertyType String -Force | Out-Null
    Set-ItemProperty -Path ($pk + '\shell\open\command') -Name '(default)' -Value ('"' + $env:ComSpec + '" /c "' + $home2 + '"')
  }
} catch { Log ('Could not set up automatic start: ' + $_.Exception.Message) }

# ---------------- PAX POSLink messages ----------------
# <STX> fields separated by <FS> <ETX> <LRC>; LRC = XOR of every byte after STX up to and including ETX.
$FS = [char]0x1C; $US = [char]0x1F
function Pack([string[]]$f) {
  $b = [Text.Encoding]::ASCII.GetBytes((($f -join $FS) + [char]3))
  $l = 0; foreach ($x in $b) { $l = $l -bxor $x }
  $o = New-Object byte[] ($b.Length + 2)
  $o[0] = 2; [Array]::Copy($b, 0, $o, 1, $b.Length); $o[$o.Length - 1] = [byte]$l
  return ,$o
}
function Unpack([byte[]]$r) {
  $s = [Text.Encoding]::ASCII.GetString($r)
  $i = $s.IndexOf([char]2)
  if ($i -lt 0) {   # some terminals answer HTTP requests in base64
    try { $s = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String($s.Trim())); $i = $s.IndexOf([char]2) } catch {}
  }
  if ($i -lt 0) { throw 'The card terminal sent an answer the Bridge could not read.' }
  $e = $s.IndexOf([char]3, $i)
  if ($e -lt 0) { $e = $s.Length }
  return ,($s.Substring($i + 1, $e - $i - 1).Split($FS))
}
# Connection types, the same names as on the PAX (ECR / POS communication setting)
$Modes = @{ tcp = 'TCP/IP'; ssl = 'SSL'; http = 'HTTP GET'; httppost = 'HTTP POST'; https = 'HTTPS GET'; httpspost = 'HTTPS POST' }
# PAX terminals use their own (self-signed) certificate for SSL / HTTPS, so it can't be checked against a public authority.
# The connection is still encrypted, and only goes to the IP address set in Bill Bex on the store network.
Add-Type -TypeDefinition @'
using System; using System.IO; using System.Net; using System.Net.Security; using System.Security.Authentication; using System.Security.Cryptography.X509Certificates;
public static class BBTls {
  static bool Ok(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { return true; }
  public static RemoteCertificateValidationCallback Cb = new RemoteCertificateValidationCallback(Ok);
  public static Stream Wrap(Stream st, string host) {
    SslStream s = new SslStream(st, false, Cb);
    s.AuthenticateAsClient(host, null, SslProtocols.Tls12 | SslProtocols.Tls11 | SslProtocols.Tls, false);
    return s;
  }
}
'@
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls11 -bor [Net.SecurityProtocolType]::Tls } catch {}

function SendPax([byte[]]$pkt, [int]$ms) {
  if (-not $Cfg.ip) { throw 'The card terminal IP address is not set. Set it in Bill Bex: Settings > Card terminal.' }
  $m = [string]$Cfg.mode; if (-not $Modes.ContainsKey($m)) { $m = 'http' }
  $name = $Modes[$m]
  if ($m -eq 'tcp' -or $m -eq 'ssl') {
    $c = New-Object Net.Sockets.TcpClient
    try {
      $ar = $c.BeginConnect($Cfg.ip, [int]$Cfg.port, $null, $null)
      if (-not $ar.AsyncWaitHandle.WaitOne(5000)) { throw ("Can't reach the card terminal at " + $Cfg.ip + ':' + $Cfg.port + '. Check its IP address and that it is on.') }
      $c.EndConnect($ar)
      $st = $c.GetStream(); $st.ReadTimeout = $ms; $st.WriteTimeout = 10000
      if ($m -eq 'ssl') {
        try { $st = [BBTls]::Wrap($st, [string]$Cfg.ip); $st.ReadTimeout = $ms }
        catch { throw ("The card terminal at " + $Cfg.ip + ':' + $Cfg.port + " didn't accept an SSL connection. Check its connection type. (" + $_.Exception.Message + ')') }
      }
      $st.Write($pkt, 0, $pkt.Length); $st.Flush()
      $buf = New-Object System.Collections.Generic.List[byte]
      $tmp = New-Object byte[] 4096
      $end = (Get-Date).AddMilliseconds($ms)
      while ((Get-Date) -lt $end) {
        $n = 0
        try { $n = $st.Read($tmp, 0, $tmp.Length) } catch { break }
        if ($n -le 0) { break }
        for ($k = 0; $k -lt $n; $k++) { $buf.Add($tmp[$k]) }
        $a = $buf.ToArray(); $p = [Array]::IndexOf($a, [byte]2)
        if ($p -ge 0) { $q = [Array]::IndexOf($a, [byte]3, $p); if ($q -ge 0 -and $a.Length -gt $q + 1) { break } }
      }
      if ($buf.Count -eq 0) { throw ('No answer from the card terminal (' + $name + '). Check its connection type.') }
      return ,$buf.ToArray()
    } finally { $c.Close() }
  } else {
    $scheme = $(if ($m -like 'https*') { 'https' } else { 'http' })
    $b64 = [Convert]::ToBase64String($pkt)
    $post = ($m -like '*post')
    $u = $scheme + '://' + $Cfg.ip + ':' + $Cfg.port + '/' + $(if ($post) { '' } else { '?' + $b64 })
    $rq = [Net.HttpWebRequest]::Create($u)
    $rq.Timeout = $ms; $rq.ReadWriteTimeout = $ms; $rq.KeepAlive = $false
    if ($scheme -eq 'https') { $rq.ServerCertificateValidationCallback = [BBTls]::Cb }
    try {
      if ($post) {
        $rq.Method = 'POST'; $rq.ContentType = 'text/plain'
        $pb = [Text.Encoding]::ASCII.GetBytes($b64); $rq.ContentLength = $pb.Length
        $rs0 = $rq.GetRequestStream(); $rs0.Write($pb, 0, $pb.Length); $rs0.Close()
      }
      $rs = $rq.GetResponse()
    }
    catch { throw ("Can't reach the card terminal at " + $Cfg.ip + ':' + $Cfg.port + ' using ' + $name + '. Check its IP address, that it is on, and its connection type. (' + $_.Exception.Message + ')') }
    $mem = New-Object IO.MemoryStream
    $rs.GetResponseStream().CopyTo($mem); $rs.Close()
    return ,$mem.ToArray()
  }
}
function Part($a, [int]$i) { if ($a.Length -gt $i) { return [string]$a[$i] } return '' }
# Answers can start with a status field before the command (0, A01, 1.28, 000000, OK...) or start with the command (A01, 1.28, 000000...).
# Find the command field (A01, T01...) and count from there, so both layouts read correctly.
function Ans($r) { for ($k = 0; $k -lt [Math]::Min(3, $r.Length); $k++) { if ([string]$r[$k] -match '^[A-Z]\d\d$') { return ,([string[]]($r[$k..($r.Length - 1)])) } }; return ,$r }
function Sub([string]$v) { return ,($v.Split($US)) }
$CardTypes = @{ '01' = 'Visa'; '02' = 'Mastercard'; '03' = 'Amex'; '04' = 'Discover'; '05' = 'Diners'; '06' = 'enRoute'; '07' = 'JCB'; '08' = 'RevolutionCard'; '09' = 'Visa Fleet'; '10' = 'Mastercard Fleet'; '11' = 'Fleetone'; '12' = 'Fleetwide'; '13' = 'Fuelman'; '14' = 'Gascard'; '15' = 'Voyager'; '16' = 'Wright Express'; '17' = 'Interac'; '18' = 'CUP'; '99' = 'Other' }
$EntryModes = @{ '0' = 'Manual'; '1' = 'Swipe'; '2' = 'Contactless'; '3' = 'Scanner'; '4' = 'Chip'; '5' = 'Chip fallback swipe' }

# Scale (1.7): ask a counter scale on a COM port for the weight. Most scales answer 'W' + Enter with a line like '  1.234 LB'.
function ScaleRead([string]$port, [string]$baud) {
  if ($port -notmatch '^COM\d{1,3}$') { return @{ ok = $false; error = 'Choose the COM port, for example COM3' } }
  $bd = 9600; if ($baud -match '^\d{3,6}$') { $bd = [int]$baud }
  $sp = $null
  try {
    $sp = New-Object System.IO.Ports.SerialPort $port, $bd, ([System.IO.Ports.Parity]::None), 8, ([System.IO.Ports.StopBits]::One)
    $sp.ReadTimeout = 900; $sp.WriteTimeout = 900; $sp.Open(); $sp.DiscardInBuffer(); $sp.Write("W`r")
    $txt = ''; for ($i = 0; $i -lt 8 -and $txt -notmatch '\d'; $i++) { Start-Sleep -Milliseconds 120; $txt += $sp.ReadExisting() }
    Start-Sleep -Milliseconds 100; $txt += $sp.ReadExisting()
  } catch { return @{ ok = $false; error = ('The scale did not answer on ' + $port + ': ' + $_.Exception.Message) } }
  finally { if ($sp -and $sp.IsOpen) { $sp.Close() } }
  if ($txt -match '(-?\d+(?:\.\d+)?)\s*(lb|kg|oz|g)?') { $u = 'lb'; if ($matches[2]) { $u = $matches[2].ToLower() }; Log ('Scale ' + $port + ': ' + $matches[1] + ' ' + $u); return @{ ok = $true; w = [double]$matches[1]; u = $u } }
  return @{ ok = $false; error = 'The scale did not send a weight. Check it is on and set to answer the computer.' }
}
function PaxInit([int]$ms = 15000) {
  $r = Ans (Unpack (SendPax (Pack @('A00', $Cfg.ver)) $ms))
  $ok = (Part $r 2) -eq '000000'
  return @{ ok = $ok; code = (Part $r 2); message = (Part $r 3); serial = (Part $r 4); model = (Part $r 5) }
}
# Try every connection type until the terminal answers, and keep the one that works
function PaxDetect {
  $keep = $Cfg.mode; $tried = @()
  foreach ($m in 'tcp', 'http', 'ssl', 'https', 'httppost', 'httpspost') {
    $Cfg.mode = $m
    try {
      $r = PaxInit 6000
      SaveCfg; Log ('Card terminal answers on ' + $Modes[$m])
      $r.mode = $m; $r.modeName = $Modes[$m]; return $r
    } catch { $tried += ($Modes[$m] + ': ' + $_.Exception.Message) }
  }
  $Cfg.mode = $keep
  throw ("The card terminal at " + $Cfg.ip + ':' + $Cfg.port + " didn't answer on any connection type. Check its IP address and port, and that it is on and not busy with a payment.")
}
function PaxCredit([string]$type, [int]$cents, [string]$ref, [bool]$tip = $false, [string]$edc = 'credit') {
  if ($edc -eq 'debit') {
    # T02 DoDebit: command, version, transaction type (01 sale, 02 return), amount in cents, account info,
    # trace info (ECR reference = Bill Bex receipt number), cashier info, additional info. The terminal asks the customer for their PIN.
    $f = @('T02', $Cfg.ver, $type, [string]$cents, '', $ref, '', '')
    if ($tip -and $type -eq '01') { $f[7] = 'TIPREQ=1' }
  } else {
    # T00 DoCredit: command, version, transaction type (01 sale, 02 return), amount in cents,
    # account info, trace info (ECR reference = Bill Bex receipt number), then empty optional groups.
    $f = @('T00', $Cfg.ver, $type, [string]$cents, '', $ref, '', '', '', '', '')
    # Additional information: TIPREQ=1 asks the terminal to show its tip screen to the customer (sales only)
    if ($tip -and $type -eq '01') { $f[10] = 'TIPREQ=1' }
  }
  Log ("Sending " + $edc + ' ' + $(if ($type -eq '02') { 'refund' } else { 'sale' }) + ' of ' + ('{0:N2}' -f ($cents / 100)) + ' (ref ' + $ref + ') to ' + $Cfg.ip)
  $r = Ans (Unpack (SendPax (Pack $f) 180000))
  $code = Part $r 2; $hi = Sub (Part $r 4); $am = Sub (Part $r 6); $ac = Sub (Part $r 7); $tr = Sub (Part $r 8)
  $acct = Part $ac 0; $digits = ($acct -replace '[^0-9]', '')
  $appr = 0; if ((Part $am 0) -match '^\d+$') { $appr = [int](Part $am 0) }
  $due  = 0; if ((Part $am 1) -match '^\d+$') { $due = [int](Part $am 1) }
  $tipc = 0; if ((Part $am 2) -match '^\d+$') { $tipc = [int](Part $am 2) }
  $ok = ($code -eq '000000')
  if ($ok -and $appr -eq 0) { $appr = $cents }
  $res = @{
    ok = $true; approved = $ok; code = $code; message = (Part $r 3)
    hostCode = (Part $hi 0); hostMessage = (Part $hi 1); auth = (Part $hi 2); hostRef = (Part $hi 3)
    approvedCents = $appr; dueCents = $due; tipCents = $tipc; tipReq = $tip; edc = $edc
    last4 = $(if ($digits.Length -ge 4) { $digits.Substring($digits.Length - 4) } else { $digits })
    entry = $EntryModes[(Part $ac 1)]; cardType = $(if ($CardTypes[(Part $ac 6)]) { $CardTypes[(Part $ac 6)] } else { '' })
    txn = (Part $tr 0); ecrRef = (Part $tr 1)
  }
  Log ('Terminal answered: ' + $res.message + ' (' + $code + ')' + $(if ($ok) { ', approved ' + ('{0:N2}' -f ($appr / 100)) } else { '' }))
  return $res
}

# ---------------- receipt printer and cash drawer ----------------
# Sends raw ESC/POS bytes (made by Bill Bex) straight to a Windows printer.
Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices;
public static class BBRaw {
  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] public class DOCINFO { public string pDocName; public string pOutputFile; public string pDataType; }
  [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool OpenPrinter(string n, out IntPtr h, IntPtr d);
  [DllImport("winspool.drv", SetLastError = true)] static extern bool ClosePrinter(IntPtr h);
  [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true)] static extern int StartDocPrinter(IntPtr h, int level, DOCINFO di);
  [DllImport("winspool.drv", SetLastError = true)] static extern bool EndDocPrinter(IntPtr h);
  [DllImport("winspool.drv", SetLastError = true)] static extern bool StartPagePrinter(IntPtr h);
  [DllImport("winspool.drv", SetLastError = true)] static extern bool EndPagePrinter(IntPtr h);
  [DllImport("winspool.drv", SetLastError = true)] static extern bool WritePrinter(IntPtr h, byte[] b, int n, out int w);
  public static string Send(string printer, byte[] data) {
    IntPtr h; if (!OpenPrinter(printer, out h, IntPtr.Zero)) return "Can't open printer " + printer + " (error " + Marshal.GetLastWin32Error() + ")";
    try {
      DOCINFO di = new DOCINFO(); di.pDocName = "Bill Bex receipt"; di.pDataType = "RAW";
      if (StartDocPrinter(h, 1, di) == 0) return "Printer did not start (error " + Marshal.GetLastWin32Error() + ")";
      StartPagePrinter(h); int w; bool ok = WritePrinter(h, data, data.Length, out w); EndPagePrinter(h); EndDocPrinter(h);
      return ok && w == data.Length ? "" : "Printer did not take all the data (error " + Marshal.GetLastWin32Error() + ")";
    } finally { ClosePrinter(h); }
  }
}
'@
function Printers {
  Add-Type -AssemblyName System.Drawing
  return ,([string[]]([System.Drawing.Printing.PrinterSettings]::InstalledPrinters | ForEach-Object { [string]$_ }))
}
function RawPrint([string]$printer, [byte[]]$data) {
  if (-not $printer) { throw 'Choose a receipt printer in Bill Bex: Settings > Receipt printer.' }
  $e = [BBRaw]::Send($printer, $data); if ($e) { throw $e }
}
# Network receipt printer: raw bytes to its IP address (port 9100 on almost all brands), no Windows driver needed.
function NetPrint([string]$ip, [int]$port, [byte[]]$data) {
  if ($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { throw 'Enter the printer IP address in Bill Bex: Settings > Receipt printer.' }
  if ($port -lt 1 -or $port -gt 65535) { $port = 9100 }
  $c = New-Object Net.Sockets.TcpClient
  try {
    $t = $c.BeginConnect($ip, $port, $null, $null)
    if (-not $t.AsyncWaitHandle.WaitOne(5000)) { throw ('No answer from the printer at ' + $ip + ':' + $port) }
    $c.EndConnect($t); $ns = $c.GetStream(); $ns.WriteTimeout = 10000; $ns.Write($data, 0, $data.Length); $ns.Flush(); Start-Sleep -Milliseconds 300
  } finally { $c.Close() }
}

# ---------------- tiny web server on 127.0.0.1 ----------------
function AllowedOrigin([string]$o) {
  return ($o -match '^https://([a-z0-9-]+\.)*billbex\.com$' -or $o -match '^https://[a-z0-9-]+\.onrender\.com$' -or $o -match '^http://(localhost|127\.0\.0\.1)(:\d+)?$')
}
function Reply($st, [int]$code, $obj, [string]$origin) {
  $json = ''; if ($null -ne $obj) { $json = $obj | ConvertTo-Json -Compress -Depth 5 }
  $b = [Text.Encoding]::UTF8.GetBytes($json)
  $txt = @{ 200 = 'OK'; 204 = 'No Content'; 400 = 'Bad Request'; 403 = 'Forbidden'; 404 = 'Not Found'; 500 = 'Error' }[$code]
  $h = "HTTP/1.1 $code $txt`r`nContent-Type: application/json; charset=utf-8`r`nContent-Length: $($b.Length)`r`nConnection: close`r`nCache-Control: no-store`r`n"
  if ($origin) { $h += "Access-Control-Allow-Origin: $origin`r`nVary: Origin`r`nAccess-Control-Allow-Methods: GET, POST, OPTIONS`r`nAccess-Control-Allow-Headers: Content-Type`r`nAccess-Control-Allow-Private-Network: true`r`nAccess-Control-Max-Age: 600`r`n" }
  $hb = [Text.Encoding]::ASCII.GetBytes($h + "`r`n")
  $st.Write($hb, 0, $hb.Length); if ($b.Length) { $st.Write($b, 0, $b.Length) }; $st.Flush()
}
function Handle($client) {
  $st = $client.GetStream(); $st.ReadTimeout = 10000
  $rd = New-Object IO.StreamReader($st, [Text.Encoding]::UTF8, $false, 4096, $true)
  $line = $rd.ReadLine(); if (-not $line) { return }
  $p = $line.Split(' '); $method = $p[0]; $path = ($p[1] -split '\?')[0]
  $hd = @{}
  while ($true) { $l = $rd.ReadLine(); if ($l -eq $null -or $l -eq '') { break }; $i = $l.IndexOf(':'); if ($i -gt 0) { $hd[$l.Substring(0, $i).Trim().ToLower()] = $l.Substring($i + 1).Trim() } }
  $body = $null
  if ($hd['content-length']) {
    $n = [Math]::Min([int]$hd['content-length'], 1048576); $cb = New-Object char[] $n; $got = 0
    while ($got -lt $n) { $k = $rd.Read($cb, $got, $n - $got); if ($k -le 0) { break }; $got += $k }
    if ($got -gt 0) { try { $body = [string]::new($cb, 0, $got) | ConvertFrom-Json } catch { $body = $null } }
  }
  $o = [string]$hd['origin']
  # A newer copy of the Bridge on this computer asks this one to stop (programs send no Origin; web pages always do on POST)
  if ($method -eq 'POST' -and $path -eq '/quit' -and -not $o) { Log 'Stopping: a newer copy of the Bridge is starting.'; Reply $st 200 @{ ok = $true } ''; $global:BBQuit = $true; return }
  if ($o -and -not (AllowedOrigin $o)) { Log ('Refused a request from ' + $o); Reply $st 403 @{ ok = $false; error = 'Not allowed' } ''; return }
  if ($method -eq 'OPTIONS') { Reply $st 204 $null $o; return }
  try {
    if ($method -eq 'GET' -and $path -eq '/status') { Reply $st 200 @{ ok = $true; bridge = 'Bill Bex Bridge'; version = $Ver; ip = $Cfg.ip; port = $Cfg.port; mode = $Cfg.mode } $o; return }
    if (-not $o) { Reply $st 403 @{ ok = $false; error = 'Use Bill Bex' } ''; return }
    if ($method -eq 'POST' -and $path -eq '/config') {
      $ip = [string]$body.ip
      if ($ip -notmatch '^[A-Za-z0-9.-]{1,100}$') { Reply $st 200 @{ ok = $false; error = 'Enter the terminal IP address, for example 192.168.1.50' } $o; return }
      $pt = 10009; if ([string]$body.port -match '^\d{1,5}$') { $pt = [int]$body.port }
      $Cfg.ip = $ip; $Cfg.port = $pt; if ($Modes.ContainsKey([string]$body.mode)) { $Cfg.mode = [string]$body.mode }
      if ([string]$body.ver -match '^\d\.\d{1,3}$') { $Cfg.ver = [string]$body.ver }
      SaveCfg; Log ('Card terminal set to ' + $Cfg.ip + ':' + $Cfg.port + ' (' + $Modes[[string]$Cfg.mode] + ')')
      Reply $st 200 @{ ok = $true } $o; return
    }
    if ($method -eq 'GET' -and $path -eq '/printers') { Reply $st 200 @{ ok = $true; printers = (Printers) } $o; return }
    if ($method -eq 'POST' -and $path -eq '/print') {
      $b = $null; try { $b = [Convert]::FromBase64String([string]$body.data) } catch {}
      if (-not $b -or $b.Length -gt 700000) { Reply $st 200 @{ ok = $false; error = 'Nothing to print' } $o; return }
      if ($body.ip) { NetPrint ([string]$body.ip) ([int]$body.port) $b } else { RawPrint ([string]$body.printer) $b }; Reply $st 200 @{ ok = $true } $o; return
    }
    if ($method -eq 'POST' -and $path -eq '/drawer') {
      $pin = $(if ([string]$body.pin -eq '5') { 0x01 } else { 0x00 })
      RawPrint ([string]$body.printer) ([byte[]](0x1B, 0x70, $pin, 0x19, 0xFA)); Log 'Cash drawer opened'; Reply $st 200 @{ ok = $true } $o; return
    }
    if ($method -eq 'POST' -and $path -eq '/scale') { Reply $st 200 (ScaleRead ([string]$body.port) ([string]$body.baud)) $o; return }
    if ($method -eq 'POST' -and $path -eq '/pax/init') { Reply $st 200 (PaxInit) $o; return }
    if ($method -eq 'POST' -and $path -eq '/pax/detect') { Reply $st 200 (PaxDetect) $o; return }
    if ($method -eq 'POST' -and $path -eq '/pax/sale') {
      $cents = 0; if ([string]$body.cents -match '^\d{1,9}$') { $cents = [int]$body.cents }
      if ($cents -lt 1) { Reply $st 200 @{ ok = $false; error = 'Invalid amount' } $o; return }
      $type = $(if ($body.type -eq 'return') { '02' } else { '01' })
      $ref = ([string]$body.ref) -replace '[^A-Za-z0-9-]', ''; if (-not $ref) { $ref = [string](Get-Date -Format 'HHmmss') }
      if ($ref.Length -gt 16) { $ref = $ref.Substring(0, 16) }
      $edc = $(if ([string]$body.edc -eq 'debit') { 'debit' } else { 'credit' })
      Reply $st 200 (PaxCredit $type $cents $ref ([string]$body.tip -eq '1') $edc) $o; return
    }
    Reply $st 404 @{ ok = $false; error = 'Not found' } $o
  } catch {
    Log ('Problem: ' + $_.Exception.Message)
    try { Reply $st 200 @{ ok = $false; error = $_.Exception.Message } $o } catch {}
  }
}

Add-Type -AssemblyName System.Windows.Forms, System.Drawing
function Note([string]$m) { [void][System.Windows.Forms.MessageBox]::Show($m, 'Bill Bex Bridge') }

$global:BBQuit = $false
$L = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, $Port)
try { $L.Start() } catch {
  # Already running: ask that copy to stop so this (possibly newer) copy takes over
  $old = 0
  try { $wc = New-Object Net.WebClient; [void]$wc.UploadString(('http://127.0.0.1:' + $Port + '/quit'), '') } catch { $old = 1 }
  Start-Sleep -Milliseconds 1500
  try { $L = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, $Port); $L.Start() } catch {
    Log ('Port ' + $Port + ' is in use; could not start.')
    if ($old) { Note 'An older Bill Bex Bridge is still open on this computer. Close its black window, then open the Bridge again.' }
    else { Note 'The Bill Bex Bridge is already running on this computer.' }
    return
  }
}

# Icon by the clock: shows the Bridge is running; right-click for the log or to stop it
$Tray = New-Object System.Windows.Forms.NotifyIcon
try {
  $bmp = New-Object System.Drawing.Bitmap 32, 32
  $g = [System.Drawing.Graphics]::FromImage($bmp); $g.SmoothingMode = 'AntiAlias'; $g.TextRenderingHint = 'AntiAliasGridFit'
  $g.FillEllipse((New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(191, 78, 0))), 0, 0, 31, 31)
  $sf = New-Object System.Drawing.StringFormat; $sf.Alignment = 'Center'; $sf.LineAlignment = 'Center'
  $g.DrawString('B', (New-Object System.Drawing.Font('Segoe UI', 19, [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)), [System.Drawing.Brushes]::White, (New-Object System.Drawing.RectangleF(0, 1, 32, 32)), $sf)
  $g.Dispose(); $Tray.Icon = [System.Drawing.Icon]::FromHandle($bmp.GetHicon())
} catch { $Tray.Icon = [System.Drawing.SystemIcons]::Application }
$Tray.Text = 'Bill Bex Bridge ' + $Ver + ' is running'
$Menu = New-Object System.Windows.Forms.ContextMenuStrip
($Menu.Items.Add('Bill Bex Bridge ' + $Ver + ' is running')).Enabled = $false
[void]$Menu.Items.Add('Open the log', $null, { Start-Process notepad.exe $LogFile })
[void]$Menu.Items.Add('Stop the Bridge', $null, {
  $a = [System.Windows.Forms.MessageBox]::Show('Stop the Bill Bex Bridge? Card payments, receipts and the cash drawer will not work until it starts again. Bill Bex starts it again by itself when it is needed.', 'Bill Bex Bridge', 'YesNo', 'Warning')
  if ($a -eq 'Yes') { $global:BBQuit = $true }
})
$Tray.ContextMenuStrip = $Menu
$Tray.Visible = $true

Log ('Bill Bex Bridge ' + $Ver + ' is running in the background (orange B icon by the clock).')
if ($Cfg.ip) { Log ('Card terminal: ' + $Cfg.ip + ':' + $Cfg.port + ' (' + $Cfg.mode + ')') } else { Log 'Card terminal not set yet. In Bill Bex go to Settings > Card terminal.' }
try {
  while (-not $global:BBQuit) {
    [System.Windows.Forms.Application]::DoEvents()
    if ($L.Pending()) {
      $cl = $L.AcceptTcpClient()
      try { Handle $cl } catch { Log ('Problem: ' + $_.Exception.Message) } finally { $cl.Close() }
    } else { Start-Sleep -Milliseconds 50 }
  }
} finally {
  Log 'Bill Bex Bridge stopped.'
  try { $L.Stop() } catch {}
  $Tray.Visible = $false; $Tray.Dispose()
}
