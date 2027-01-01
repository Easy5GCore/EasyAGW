package hanet

import (
	"path/filepath"

	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// The pairing engine (internal/hapair, ported from the canonical products)
// manages the active target and the networkd drop-in of the floating
// addresses through these package-level helpers. They mirror the canonical
// hanet surface, named for EasyAGW. The floating drop-in itself is rendered
// by DropinContent (see net.go); DropinPath says where it lives.

// TargetPath is the unit file of the active target: the systemd target that
// starts and stops together the units that run only on the active node.
var TargetPath = "/etc/systemd/system/" + hanode.ActiveTarget

// DropInName is the file name of the HA drop-in every HA-managed systemd unit
// gets (it makes the unit part of the active target and refuses to start off
// the active node).
const DropInName = "20-easyagw-ha.conf"

const haHeader = "# Managed by EasyAGW. Edits here are overwritten: use the web UI.\n"

// TargetUnit is the active target's unit file. The condition keeps the target,
// and everything it pulls in, from starting on a node that is not active: the
// controller creates the marker when the node becomes active and removes it
// when it stops being so, and the marker lives under /run, so a booted node is
// never active until the controller says so.
func TargetUnit() string {
	return haHeader + `[Unit]
Description=EasyAGW HA: the services of the active node
Documentation=https://github.com/Easy5GCore/EasyAGW
ConditionPathExists=` + hanode.ActiveMarker + `
`
}

// DropinPath is where a networkd file's HA drop-in lives:
// <dir>/<file>.d/ha.conf. It matches the path the controller's own
// (*Net).DropinPath uses for the floating addresses, so the pairing engine and
// the controller agree on one file.
func DropinPath(dir, file string) string {
	return filepath.Join(dir, file+".d", "ha.conf")
}
