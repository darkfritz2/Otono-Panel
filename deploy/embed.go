// Package deploy carries the scripts the root agent runs itself: the copy of deploy/ on a server is
// from its installation and does not follow panel updates.
package deploy

import _ "embed"

// PanelRestore is panel-restore.sh (agent panel_restore.go).
//
//go:embed panel-restore.sh
var PanelRestore []byte
