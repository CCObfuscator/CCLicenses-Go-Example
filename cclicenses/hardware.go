package cclicenses

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

// How many values are kept for each code. The codes and these limits are fixed by the server.
var limits = map[string]int{"sm": 1, "bb": 1, "dk": 3, "rm": 4, "cp": 1, "gp": 2, "mc": 3, "os": 1}

// Many boards leave texts such as "Default string": they would be equal on thousands of computers.
var placeholders = regexp.MustCompile(`^(TOBEFILLED.*|DEFAULTSTRING|SYSTEMSERIALNUMBER|(BASE|MOTHER)?BOARDSERIAL.*|SERIALNUMBER|NONE|NOTSPECIFIED|NOTAPPLICABLE|NOTAVAILABLE|NOTPROVIDED|UNKNOWN|INVALID|EMPTY|OEM|0?123456789.*|03000200040005000006000700080009)$`)
var notSerial = regexp.MustCompile(`[^A-Z0-9]`)
var virtualMakers = []string{"005056", "000C29", "000569", "080027", "00155D", "001C42"}

type part struct{ code, value string }

// HardwareID returns the CC-HWID: it identifies this computer by several independent parts instead of
// a single value.
//
// Each part is hashed together with the application name, so serial numbers never leave the computer.
// The server recognises the computer while most of its parts are the same: a new disk, more memory or
// a reinstalled system do not need a reset. Nothing is stored on the computer, so there is nothing to
// delete to look like a new one. It does not need administrator rights.
func HardwareID(appName string) string {
	var parts []part
	switch runtime.GOOS {
	case "windows":
		parts = readWindows()
	case "darwin":
		parts = readMac()
	default:
		parts = readLinux()
	}
	found := map[string][]string{}
	for _, item := range append(parts, readNetworkCards()...) {
		value := strings.ToUpper(strings.Join(strings.Fields(item.value), " "))
		if limits[item.code] == 0 || !isReal(value) {
			continue
		}
		sum := sha256.Sum256([]byte("cchwid1\n" + appName + "\n" + item.code + "\n" + value))
		found[item.code] = append(found[item.code], item.code+hex.EncodeToString(sum[:])[:20])
	}
	var id []string
	for code, values := range found {
		slices.Sort(values)
		values = slices.Compact(values)
		id = append(id, values[:min(len(values), limits[code])]...)
	}
	slices.Sort(id)
	return strings.Join(append([]string{"cch1"}, id...), ".")
}

func isReal(value string) bool {
	serial := notSerial.ReplaceAllString(value[strings.LastIndex(value, "|")+1:], "")
	return len(serial) >= 4 && strings.Trim(serial, serial[:1]) != "" && !placeholders.MatchString(serial)
}

// Random addresses (second bit of the first byte) and virtual machine adapters change too often.
func readNetworkCards() (parts []part) {
	cards, _ := net.Interfaces()
	for _, card := range cards {
		if len(card.HardwareAddr) != 6 || card.HardwareAddr[0]&3 != 0 {
			continue
		}
		if mac := strings.ToUpper(hex.EncodeToString(card.HardwareAddr)); !slices.Contains(virtualMakers, mac[:6]) {
			parts = append(parts, part{"mc", mac})
		}
	}
	return parts
}

// Windows answers through CIM.
const windowsScript = `
$ErrorActionPreference = 'SilentlyContinue'
Get-CimInstance Win32_ComputerSystemProduct | % { 'sm=' + $_.UUID.Replace('-', '') }
Get-CimInstance Win32_BaseBoard | % { 'bb=' + $_.Product + '|' + $_.SerialNumber }
Get-CimInstance Win32_Processor | select -First 1 | % { 'cp=' + $_.ProcessorId + '|' + $_.Name }
Get-CimInstance Win32_PhysicalMemory | % { 'rm=' + $_.PartNumber + '|' + $_.SerialNumber }
Get-CimInstance Win32_DiskDrive | ? { $_.InterfaceType -ne 'USB' -and $_.PNPDeviceID -notlike 'USB*' } | % { 'dk=' + $_.SerialNumber }
Get-CimInstance Win32_VideoController | ? PNPDeviceID -like 'PCI*' | % { 'gp=' + $_.PNPDeviceID.Split('\')[1] }
'os=' + (Get-ItemProperty HKLM:\SOFTWARE\Microsoft\Cryptography).MachineGuid`

func readWindows() (parts []part) {
	// Full path: the first "powershell.exe" found in PATH could belong to someone else.
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	output, _ := hidden(exec.Command(filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe"), "-NoProfile", "-NonInteractive", "-Command", windowsScript)).Output()
	for line := range strings.Lines(string(output)) {
		if code, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			parts = append(parts, part{code, value})
		}
	}
	return parts
}

func readLinux() (parts []part) {
	read := func(file string) string {
		data, _ := os.ReadFile(file)
		return strings.TrimSpace(string(data))
	}
	// These two can only be read by root; without them the other parts are enough.
	parts = append(parts, part{"sm", strings.ReplaceAll(read("/sys/class/dmi/id/product_uuid"), "-", "")},
		part{"bb", read("/sys/class/dmi/id/board_name") + "|" + read("/sys/class/dmi/id/board_serial")})
	disk, partition := regexp.MustCompile(`^(nvme|ata|scsi|virtio)-`), regexp.MustCompile(`^(nvme|ata|scsi|virtio)-(eui|nvme)|-part[0-9]+$`)
	disks, _ := os.ReadDir("/dev/disk/by-id")
	for _, entry := range disks {
		if disk.MatchString(entry.Name()) && !partition.MatchString(entry.Name()) {
			parts = append(parts, part{"dk", entry.Name()})
		}
	}
	if model := regexp.MustCompile(`(?m)^model name\s*:\s*(.+)$`).FindStringSubmatch(read("/proc/cpuinfo")); model != nil {
		parts = append(parts, part{"cp", model[1]})
	}
	devices, _ := filepath.Glob("/sys/bus/pci/devices/*")
	for _, device := range devices {
		if strings.HasPrefix(read(device+"/class"), "0x03") {
			parts = append(parts, part{"gp", read(device+"/vendor") + read(device+"/device") + read(device+"/subsystem_device")})
		}
	}
	// In a container, share the file of the host: docker run -v /etc/machine-id:/etc/machine-id:ro
	machine := read("/etc/machine-id")
	if machine == "" {
		machine, _ = os.Hostname()
	}
	return append(parts, part{"os", machine})
}

func readMac() []part {
	run := func(file string, arguments ...string) string {
		output, _ := exec.Command(file, arguments...).Output()
		return string(output)
	}
	board := run("/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	find := func(name string) string {
		if match := regexp.MustCompile(`"` + name + `" = "([^"]+)"`).FindStringSubmatch(board); match != nil {
			return match[1]
		}
		return ""
	}
	return []part{{"sm", find("IOPlatformUUID")}, {"bb", find("IOPlatformSerialNumber")}, {"cp", run("/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string")}}
}
