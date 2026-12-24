//go:build windows

package detect

import (
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

var hidClassGUID = windows.GUID{
	Data1: 0x745a17a0,
	Data2: 0x74d3,
	Data3: 0x11d0,
	Data4: [8]byte{0xb6, 0xfe, 0x00, 0xa0, 0xc9, 0x0f, 0x57, 0xda},
}

type HIDDevice struct {
	ID   string
	Name string
}

type HIDShellProcess struct {
	PID         uint32
	PPID        uint32
	Create      int64
	Name        string
	Path        string
	CommandLine string
}

func PresentUSBHIDDevices() ([]HIDDevice, error) {
	set, err := windows.SetupDiGetClassDevsEx(&hidClassGUID, "", 0, windows.DIGCF_PRESENT, 0, "")
	if err != nil {
		return nil, fmt.Errorf("enumerate HID devices: %w", err)
	}
	defer windows.SetupDiDestroyDeviceInfoList(set)

	var devices []HIDDevice
	for index := 0; ; index++ {
		info, err := windows.SetupDiEnumDeviceInfo(set, index)
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("enumerate HID device %d: %w", index, err)
		}
		hardware, err := windows.SetupDiGetDeviceRegistryProperty(set, info, windows.SPDRP_HARDWAREID)
		if err != nil {
			continue
		}
		ids := registryStrings(hardware)
		enumeratorValue, _ := windows.SetupDiGetDeviceRegistryProperty(set, info, windows.SPDRP_ENUMERATOR_NAME)
		locationValue, _ := windows.SetupDiGetDeviceRegistryProperty(set, info, windows.SPDRP_LOCATION_PATHS)
		if !isUSBHID(ids, registryStrings(enumeratorValue), registryStrings(locationValue)) {
			continue
		}
		name := ""
		if value, propErr := windows.SetupDiGetDeviceRegistryProperty(set, info, windows.SPDRP_FRIENDLYNAME); propErr == nil {
			name, _ = value.(string)
		}
		if name == "" {
			if value, propErr := windows.SetupDiGetDeviceRegistryProperty(set, info, windows.SPDRP_DEVICEDESC); propErr == nil {
				name, _ = value.(string)
			}
		}
		devices = append(devices, HIDDevice{
			ID:   fmt.Sprintf("%s|%d", strings.Join(ids, "|"), info.DevInst),
			Name: name,
		})
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].ID < devices[j].ID })
	return devices, nil
}

func registryStrings(value interface{}) []string {
	switch v := value.(type) {
	case string:
		if v != "" {
			return []string{v}
		}
	case []string:
		return v
	}
	return nil
}

func isUSBHID(hardwareIDs, enumerators, locations []string) bool {
	isHID := false
	for _, id := range hardwareIDs {
		id = strings.ToUpper(id)
		if strings.HasPrefix(id, `HID\VID_`) || strings.HasPrefix(id, `USB\VID_`) {
			isHID = true
			break
		}
	}
	if !isHID {
		return false
	}
	for _, name := range enumerators {
		if strings.EqualFold(name, "USB") {
			return true
		}
	}
	for _, location := range locations {
		if strings.Contains(strings.ToUpper(location), "USB") {
			return true
		}
	}
	return false
}

func newlyConnectedHIDs(devices []HIDDevice, previous map[string]bool) []HIDDevice {
	var added []HIDDevice
	for _, device := range devices {
		if !previous[device.ID] {
			added = append(added, device)
		}
	}
	return added
}

func ShellProcessesStartedSince(since, until time.Time) ([]HIDShellProcess, error) {
	snapshot, err := procinfo.Snapshot()
	if err != nil {
		return nil, err
	}
	var out []HIDShellProcess
	for _, entry := range snapshot {
		if !isHIDShellName(entry.Exe) || entry.CreateTime == 0 ||
			procinfo.CreateTimeAt(entry.CreateTime).Before(since) ||
			procinfo.CreateTimeAt(entry.CreateTime).After(until) {
			continue
		}
		path, pathErr := procinfo.ImagePath(entry.PID)
		if pathErr != nil {
			continue
		}
		commandLine, _ := procinfo.CommandLine(entry.PID)
		out = append(out, HIDShellProcess{
			PID: entry.PID, PPID: entry.PPID, Create: entry.CreateTime,
			Name: filepath.Base(path), Path: path, CommandLine: commandLine,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Create < out[j].Create })
	return out, nil
}

func isHIDShellName(name string) bool {
	switch strings.ToLower(filepath.Base(strings.ReplaceAll(name, "/", `\`))) {
	case "cmd.exe", "powershell.exe", "pwsh.exe":
		return true
	default:
		return false
	}
}
