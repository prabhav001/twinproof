# Laptop half of the ESP32 bridge: read one sniffer node on a Windows COM port, print each line.
#
# Use it when a node is plugged into the laptop instead of the board or a Pi. Pipe it into ssh so the
# board-side half (esp_stdin_udp.py) adds "ts" on the board's clock and sends each Observation to the
# engine on UDP 127.0.0.1:5005:
#
#   pwsh -NoProfile -File esp32\tools\esp_serial_out.ps1 -Port COM7 -Dtr |
#     ssh arduino@twinproof.local "python3 -u ~/twinproof/esp32/tools/esp_stdin_udp.py"
#
# -Dtr: set it for an ESP32-S3 on its native USB port (nodes 1 and 3). Leave it off for the classic
# ESP32 behind a CP210x (node 2), so the reset lines stay untouched.
# Only one program can read a COM port; close the Arduino serial monitor first. Stop with Ctrl-C.
# Find the port: [System.IO.Ports.SerialPort]::GetPortNames()   (node 3's USB serial number is its MAC)
param(
  [Parameter(Mandatory)][string]$Port,
  [int]$Baud = 115200,
  [switch]$Dtr
)
$ErrorActionPreference = 'Stop'
if ([System.IO.Ports.SerialPort]::GetPortNames() -notcontains $Port) {
  [Console]::Error.WriteLine("$Port not found. Ports now: $([System.IO.Ports.SerialPort]::GetPortNames() -join ', ')")
  exit 1
}
$sp = New-Object System.IO.Ports.SerialPort $Port, $Baud, 'None', 8, 'One'
$sp.NewLine = "`n"
$sp.ReadTimeout = 15000
$sp.DtrEnable = [bool]$Dtr
$sp.RtsEnable = $false
$sp.Open()
[Console]::Error.WriteLine("open $Port at $Baud, DTR=$($sp.DtrEnable)")
try {
  while ($true) {
    try {
      $line = $sp.ReadLine().TrimEnd("`r")
    } catch [System.TimeoutException] {
      [Console]::Error.WriteLine("no data from $Port for 15 s")
      continue
    }
    [Console]::Out.WriteLine($line)
    [Console]::Out.Flush()
  }
} finally {
  $sp.Close()
}
