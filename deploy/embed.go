// Package deploy carries the scripts the root agent runs itself: the copy of deploy/ on a server is
// from its installation and does not follow panel updates.
package deploy

import "embed"

// PanelRestore is panel-restore.sh (agent panel_restore.go).
//
//go:embed panel-restore.sh
var PanelRestore []byte

// NodeJoin is join.sh, the script a new server runs to become a node (api node_join.go).
//
//go:embed join.sh
var NodeJoin []byte

// PanelUnit is the panel's own service file, which a panel update brings along (agent release_system.go).
//
//go:embed otonod.service
var PanelUnit []byte

// EmailSuite and Radicale install webmail and calendars (agent webmail_install.go).
//
//go:embed email-suite.sh
var EmailSuite []byte

//go:embed radicale.sh
var Radicale []byte

// NodeFiles is what join.sh needs from deploy/ on the new server: the installer in its node
// mode and the files it installs. From the panel's own program, so a node is installed by the
// panel's version of them.
//
//go:embed install.sh otono-agent.service otono-tmpfiles.conf
var NodeFiles embed.FS
