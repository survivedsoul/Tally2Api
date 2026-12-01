<#
  Tally2Api local relay
  ---------------------
  Tally posts plain HTTP to this machine (http://localhost:8080/api/sales); the relay forwards
  the request over HTTPS (TLS 1.2 + SNI) to Render and returns Render's reply to Tally unchanged.

  Why: Render rejects TLS handshakes from clients that don't send SNI / use old TLS, which is
  what Tally's built-in HTTP client does (Tally error 10054). Windows' own .NET HTTPS works.

  - Listens on 127.0.0.1 only: nothing on the network can reach it, no firewall rule needed.
  - No admin rights, no install, no registry changes.
  - Headers (Authorization, X-Timestamp, X-Signature, ...) and body are passed through as-is.

  Run:   powershell -ExecutionPolicy Bypass -File tally-relay.ps1
  Tally: set the URL to http://localhost:8080/api/sales
#>
param(
  [int]$Port = 8080,
  [string]$Target = 'https://tally2api.onrender.com',
  [int]$TimeoutSec = 120   # Render's free plan can take ~60s to wake up
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Target  = $Target.TrimEnd('/')
$Latin1  = [Text.Encoding]::GetEncoding(28591)
$MaxBody = 30MB   # above the API's own 25 MB limit, so the API's clearer error is what Tally sees
# Hop-by-hop / restricted headers that must not be copied onto the outgoing request.
$Skip = @('host', 'connection', 'content-length', 'transfer-encoding', 'expect', 'keep-alive',
          'proxy-connection', 'te', 'trailer', 'upgrade', 'date', 'range', 'if-modified-since')

function Read-HttpLine([IO.Stream]$s) {
  $buf = New-Object IO.MemoryStream
  while ($true) {
    $b = $s.ReadByte()
    if ($b -lt 0) { if ($buf.Length -eq 0) { return $null }; break }
    if ($b -eq 10) { break }
    if ($b -ne 13) { $buf.WriteByte([byte]$b) }
    if ($buf.Length -gt 16KB) { throw 'header line too long' }
  }
  $Latin1.GetString($buf.ToArray())
}

function Read-Exact([IO.Stream]$s, [int]$n) {
  $data = New-Object byte[] $n
  $off = 0
  while ($off -lt $n) {
    $r = $s.Read($data, $off, $n - $off)
    if ($r -le 0) { throw 'client closed the connection before sending the full body' }
    $off += $r
  }
  , $data
}

function Read-Chunked([IO.Stream]$s) {
  $ms = New-Object IO.MemoryStream
  while ($true) {
    $line = Read-HttpLine $s
    if ($null -eq $line) { throw 'bad chunked body' }
    $size = [Convert]::ToInt32(($line -split ';')[0].Trim(), 16)
    if ($size -eq 0) { while (Read-HttpLine $s) { }; break }   # skip trailers up to the blank line
    if ($ms.Length + $size -gt $MaxBody) { throw 'body too large' }
    $chunk = Read-Exact $s $size
    $ms.Write($chunk, 0, $chunk.Length)
    [void](Read-HttpLine $s)
  }
  , $ms.ToArray()
}

function Send-Reply([IO.Stream]$s, [int]$code, [string]$reason, [string]$ctype, [byte[]]$body) {
  if (-not $body) { $body = [byte[]]@() }
  $head = "HTTP/1.1 $code $reason`r`n"
  if ($ctype) { $head += "Content-Type: $ctype`r`n" }
  $head += "Content-Length: $($body.Length)`r`nConnection: close`r`n`r`n"
  $h = $Latin1.GetBytes($head)
  $s.Write($h, 0, $h.Length)
  if ($body.Length) { $s.Write($body, 0, $body.Length) }
  $s.Flush()
}

function Get-WebException($err) {
  $e = $err.Exception
  while ($e) { if ($e -is [Net.WebException]) { return $e }; $e = $e.InnerException }
  $null
}

function Invoke-Forward([string]$method, [string]$path, $headers, [byte[]]$body) {
  $req = [Net.HttpWebRequest]::Create($Target + $path)
  $req.Method = $method
  $req.Timeout = $TimeoutSec * 1000
  $req.ReadWriteTimeout = $TimeoutSec * 1000
  $req.AllowAutoRedirect = $false
  foreach ($h in $headers) {
    $name = $h[0]; $value = $h[1]
    switch ($name.ToLowerInvariant()) {
      { $Skip -contains $_ } { break }
      'content-type' { $req.ContentType = $value; break }
      'accept'       { $req.Accept = $value; break }
      'user-agent'   { $req.UserAgent = $value; break }
      'referer'      { $req.Referer = $value; break }
      default        { $req.Headers.Add($name, $value) }
    }
  }
  if ($body.Length -gt 0 -and $method -notin @('GET', 'HEAD')) {
    $req.ContentLength = $body.Length
    $rs = $req.GetRequestStream()
    $rs.Write($body, 0, $body.Length)
    $rs.Close()
  }
  try { $resp = $req.GetResponse() }
  catch {
    $we = Get-WebException $_
    if ($we -and $we.Response) { $resp = $we.Response } else { throw }
  }
  try {
    $ms = New-Object IO.MemoryStream
    $resp.GetResponseStream().CopyTo($ms)
    @{ Code = [int]$resp.StatusCode; Reason = $resp.StatusDescription; Type = $resp.ContentType; Body = $ms.ToArray() }
  } finally { $resp.Close() }
}

$listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, $Port)
try { $listener.Start() }
catch { Write-Host "Cannot listen on port $Port (already in use?). Try: -Port 8081" -ForegroundColor Red; exit 1 }
Write-Host "Tally2Api relay: http://localhost:$Port  ->  $Target   (Ctrl+C to stop)" -ForegroundColor Green

try {
  while ($true) {
    if (-not $listener.Pending()) { Start-Sleep -Milliseconds 100; continue }   # polling keeps Ctrl+C working
    $client = $listener.AcceptTcpClient()
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $method = '-'; $path = '-'; $code = 0; $note = ''
    try {
      $client.ReceiveTimeout = 30000
      $client.SendTimeout = 30000
      $s = $client.GetStream()

      $first = Read-HttpLine $s
      if (-not $first) { continue }
      $parts = $first -split ' '
      $method = $parts[0]; $path = $parts[1]

      $headers = New-Object System.Collections.ArrayList
      $len = 0; $chunked = $false; $expect = $false
      while ($true) {
        $line = Read-HttpLine $s
        if (-not $line) { break }
        $i = $line.IndexOf(':')
        if ($i -lt 1) { continue }
        $name = $line.Substring(0, $i).Trim(); $value = $line.Substring($i + 1).Trim()
        switch ($name.ToLowerInvariant()) {
          'content-length'    { $len = [int]$value }
          'transfer-encoding' { if ($value -match 'chunked') { $chunked = $true } }
          'expect'            { if ($value -match '100-continue') { $expect = $true } }
        }
        [void]$headers.Add(@($name, $value))
      }

      if (-not $path -or -not $path.StartsWith('/')) {
        $code = 400; $note = 'bad request line'
        Send-Reply $s 400 'Bad Request' 'application/json' ([Text.Encoding]::UTF8.GetBytes('{"error":"relay: bad request line"}'))
        continue
      }
      if ($len -gt $MaxBody) { throw 'body too large' }
      if ($expect) { $c = $Latin1.GetBytes("HTTP/1.1 100 Continue`r`n`r`n"); $s.Write($c, 0, $c.Length); $s.Flush() }

      if ($chunked) { $body = Read-Chunked $s }
      elseif ($len -gt 0) { $body = Read-Exact $s $len }
      else { $body = [byte[]]@() }

      $r = Invoke-Forward $method $path $headers $body
      $code = $r.Code
      Send-Reply $s $r.Code $r.Reason $r.Type $r.Body
    }
    catch {
      $code = 502
      $note = $_.Exception.Message
      if ($_.Exception.InnerException) { $note = $_.Exception.InnerException.Message }
      $json = @{ error = "relay: $note" } | ConvertTo-Json -Compress
      try { Send-Reply $s 502 'Bad Gateway' 'application/json' ([Text.Encoding]::UTF8.GetBytes($json)) } catch { }
    }
    finally {
      $client.Close()
      $color = if ($code -ge 200 -and $code -lt 300) { 'Gray' } else { 'Yellow' }
      Write-Host ("{0}  {1,-5} {2}  -> {3}  {4}ms  {5}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'),
                  $method, $path, $code, $sw.ElapsedMilliseconds, $note) -ForegroundColor $color
    }
  }
}
finally { $listener.Stop() }
